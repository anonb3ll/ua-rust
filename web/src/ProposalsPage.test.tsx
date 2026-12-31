import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AgentsPage } from "./AgentsPage";
import { type AgentsSearch, parseAgentsSearch, validateAgentsSearch } from "./agents";
import { parsePlansSearch, type PlansSearch, validatePlansSearch } from "./coord";
import { NeedsYouQueue } from "./NeedsYouQueue";
import { PlanDetailPage } from "./PlanDetailPage";
import { PlansPage } from "./PlansPage";
import {
  buildProposalItemEdits,
  buildStartFromPlanSearch,
  formatTimeoutLimit,
  isWorkProposalId,
  type WorkProposalDetail,
} from "./proposals";

const PID = "wp_0123456789ab";

function sampleProposal(over: Partial<WorkProposalDetail> = {}): WorkProposalDetail {
  return {
    id: PID,
    title: "Audit <script>alert(1)</script> frontend",
    goal: "Check the ten largest files under web/src\nKeep it read-only.",
    proposer: "lead-1",
    status: "pending",
    reporting_mode: "final_only",
    created_at: "2026-12-30T14:00:00Z",
    updated_at: "2026-12-30T14:00:00Z",
    withdrawn_at: null,
    items: [
      {
        index: 0,
        title: "List large web/src files",
        notes: "Inspect <b>web/src</b> and report sizes.",
        scope: { repo: "owner/ua-rust", files: ["web/src/AgentsPage.tsx"] },
        priority: "high",
        planned_run: {
          agent: "builder-1",
          node: "workstation",
          backend: "agy",
          cwd: "/srv/work/ua-rust",
          timeout_s: 180,
        },
        status: "pending",
        filed_digest: "a".repeat(64),
        contract_digest: "a".repeat(64),
        edited: false,
        task_id: null,
      },
      {
        index: 1,
        title: "Write manual notes",
        notes: "Summarize findings.",
        scope: { repo: null, files: [] },
        priority: "med",
        planned_run: null,
        status: "pending",
        filed_digest: "b".repeat(64),
        contract_digest: "b".repeat(64),
        edited: false,
        task_id: null,
      },
    ],
    ...over,
  };
}

let sessionBody: Record<string, unknown>;
let currentProposal: WorkProposalDetail;
let decideCalls: Array<Record<string, unknown>>;
let decideAnswer: (params: Record<string, unknown>) => [number, unknown];
let previewCalls: Array<Record<string, unknown>>;
let previewAnswer: (params: Record<string, unknown>) => [number, unknown];
let stopStartsCalls: Array<Record<string, unknown>>;
let stopStartsAnswer: (params: Record<string, unknown>) => [number, unknown];
let dispatchCalls: Array<Record<string, unknown>>;
let approvalDetailBody: Record<string, unknown>;

beforeEach(() => {
  localStorage.clear();
  decideCalls = [];
  previewCalls = [];
  stopStartsCalls = [];
  dispatchCalls = [];
  currentProposal = sampleProposal();
  sessionBody = {
    identity: "owner-1",
    kind: "human",
    verified: true,
    auth: "cookie",
    csrf_token: "csrf-prop-1",
    org_id: "default",
    hub_owner: true,
    owner_dispatch_self_approve_enabled: true,
    plan_start_approval_enabled: false,
    profile: "coordinator",
    enforce_profile: true,
    ui_capabilities: {
      dispatch_task: true,
      dispatch_cancel: true,
      approval_resolve: true,
      work_proposal_decide: true,
    },
  };
  previewAnswer = (params) => {
    const validHours = typeof params.valid_hours === "number" ? params.valid_hours : 8;
    const decisions =
      (params.decisions as Array<{ index: number; approve: boolean; edits?: Record<string, unknown> }>) ??
      [];
    const starts = decisions
      .filter((d) => d.approve)
      .map((d) => {
        const it = currentProposal.items.find((x) => x.index === d.index)!;
        const pr =
          (d.edits?.planned_run as WorkProposalDetail["items"][number]["planned_run"]) ??
          it.planned_run!;
        return {
          index: it.index,
          title: typeof d.edits?.title === "string" ? d.edits.title : it.title,
          agent: pr.agent,
          node: pr.node,
          backend: pr.backend,
          cwd: pr.cwd,
          cwd_realpath: pr.cwd,
          timeout_s: pr.timeout_s,
          contract_digest: it.contract_digest,
          launch_digest: "c".repeat(64),
          prompt: `Task #{task_id}: ${it.title}\nInspect <script>alert(2)</script> files.\nRun: {run_id}`,
        };
      });
    return [
      200,
      {
        preview: {
          proposal_id: currentProposal.id,
          lead: currentProposal.proposer,
          approver: "owner-1",
          valid_hours: validHours,
          lease_seconds: 3600,
          max_live_per_plan: 2,
          review: "every result comes back to the approver",
          preview_sha256: `sha-${validHours}h-v1`,
          starts,
        },
      },
    ];
  };
  stopStartsAnswer = () => {
    const nextStarts = (currentProposal.starts ?? []).map((s) =>
      s.state === "active" ? { ...s, state: "stopped", state_reason: "stopped" } : s,
    );
    currentProposal = { ...currentProposal, starts: nextStarts };
    return [
      200,
      {
        ok: true,
        proposal_id: currentProposal.id,
        stopped_tasks: [500],
        cancelled: [],
        running: [],
        starts: nextStarts,
      },
    ];
  };
  decideAnswer = (params) => {
    const decisions = (params.decisions as Array<{ index: number; approve: boolean; edits?: Record<string, unknown> }>) ?? [];
    const nextItems = currentProposal.items.map((it) => {
      const d = decisions.find((x) => x.index === it.index);
      if (!d) return it;
      if (!d.approve) {
        return { ...it, status: "rejected", decided_by: "owner-1", decided_at: "2026-12-30T14:05:00Z" };
      }
      const edits = d.edits ?? {};
      const nextPr = edits.clear_planned_run
        ? null
        : edits.planned_run
          ? (edits.planned_run as WorkProposalDetail["items"][number]["planned_run"])
          : it.planned_run;
      return {
        ...it,
        title: typeof edits.title === "string" ? edits.title : it.title,
        notes: typeof edits.notes === "string" ? edits.notes : it.notes,
        priority: typeof edits.priority === "string" ? edits.priority : it.priority,
        planned_run: nextPr,
        edited: Object.keys(edits).length > 0,
        status: "approved",
        decided_by: "owner-1",
        decided_at: "2026-12-30T14:05:00Z",
        task_id: 500 + it.index,
      };
    });
    const anyPending = nextItems.some((it) => it.status === "pending");
    const anyApproved = nextItems.some((it) => it.status === "approved");
    currentProposal = {
      ...currentProposal,
      status: anyPending ? "pending" : anyApproved ? "approved" : "rejected",
      items: nextItems,
    };
    return [200, { ok: true, proposal: currentProposal }];
  };
  approvalDetailBody = {
    id: 901,
    tool: "dispatch_task",
    status: "pending",
    requested_by: "owner-1",
    created_at: "2026-12-30T14:10:00Z",
    payload: {
      task_id: 500,
      agent: "builder-1",
      node: "workstation",
      backend: "agy",
      node_cwd: "/srv/work/ua-rust",
      node_timeout_s: 300,
      review_on_finish: true,
    },
    display: {
      node_dispatch: {
        node: "workstation",
        backend: "agy",
        cwd: "/srv/work/ua-rust",
        timeout_s: 300,
        prompt_preview: "Task #500: List large web/src files",
      },
    },
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json(sessionBody);
    }
    if (url === "/api/approvals/901") {
      return Response.json(approvalDetailBody);
    }
    const tool = url.replace("/api/tools/", "");
    const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    if (tool === "coordination_manage") {
      const action = String(args.action ?? "");
      const params = (args.params ?? {}) as Record<string, unknown>;
      if (action === "work_proposal_list") {
        const status = params.status;
        const rows =
          !status || status === currentProposal.status
            ? [
                {
                  id: currentProposal.id,
                  title: currentProposal.title,
                  goal: currentProposal.goal,
                  proposer: currentProposal.proposer,
                  status: currentProposal.status,
                  reporting_mode: currentProposal.reporting_mode,
                  created_at: currentProposal.created_at,
                  updated_at: currentProposal.updated_at,
                  item_counts: {
                    pending: currentProposal.items.filter((i) => i.status === "pending").length,
                    approved: currentProposal.items.filter((i) => i.status === "approved").length,
                    rejected: currentProposal.items.filter((i) => i.status === "rejected").length,
                  },
                },
              ]
            : [];
        return Response.json({ proposals: rows });
      }
      if (action === "work_proposal_get") {
        if (params.proposal_id === currentProposal.id) {
          return Response.json({ proposal: currentProposal });
        }
        return Response.json({ message: "unknown work proposal" }, { status: 404 });
      }
      if (action === "work_proposal_decide") {
        decideCalls.push(params);
        const [status, body] = decideAnswer(params);
        return Response.json(body, { status });
      }
      if (action === "work_proposal_start_preview") {
        previewCalls.push(params);
        const [status, body] = previewAnswer(params);
        return Response.json(body, { status });
      }
      if (action === "work_proposal_starts_stop") {
        stopStartsCalls.push(params);
        const [status, body] = stopStartsAnswer(params);
        return Response.json(body, { status });
      }
      if (action === "needs_you") {
        return Response.json({
          rows: [
            {
              kind: "plan",
              id: PID,
              title: currentProposal.title,
              from: "lead-1",
              why: currentProposal.goal,
              recommendation: null,
              blocks: null,
              minutes: null,
              created_at: currentProposal.created_at,
              link: `/ui/app/plans/${PID}`,
              pending_items: 2,
              total_items: 2,
            },
          ],
          total: 1,
          complete: true,
          sources: {
            approvals: { total: 0, shown: 0 },
            questions: { total: 0, shown: 0 },
            tasks: { total: 0, shown: 0 },
            plans: { total: 1, shown: 1 },
          },
        });
      }
      if (action === "question_list") {
        return Response.json({ questions: [], count: 0, total: 0 });
      }
    }
    if (tool === "plan_list") return Response.json({ plans: [] });
    if (tool === "delegate_list") return Response.json({ delegations: [] });
    if (tool === "agent_list") {
      return Response.json({
        agents: [{ label: "builder-1", status: "online", kind: "agent", host: "workstation" }],
      });
    }
    if (tool === "session_list") return Response.json({ sessions: [], open: 0, live: 0, total: 0 });
    if (tool === "task_list") {
      const status = args.status;
      if (status === "open") {
        return Response.json({
          tasks: [
            {
              id: 500,
              title: "List large web/src files",
              status: "open",
              next_owner: "builder-1",
              worktree_path: "/srv/work/ua-rust",
            },
          ],
          truncated: false,
        });
      }
      return Response.json({ tasks: [], truncated: false });
    }
    if (tool === "run_list") return Response.json({ runs: [], truncated: false });
    if (tool === "node_list") {
      return Response.json({
        nodes: [
          {
            node: "workstation",
            agent: "builder-1",
            status: "live",
            live: true,
            backends: ["agy", "codex"],
            facts: {
              backends: ["agy", "codex"],
              worktree_roots: [{ path: "/srv/work", realpath: "/srv/work", exists: true }],
              repos: [{ name: "ua-rust", path: "/srv/work/ua-rust", realpath: "/srv/work/ua-rust" }],
            },
          },
        ],
      });
    }
    if (tool === "approval_pending") return Response.json({ pending: [] });
    if (tool === "platform_object_get" && args.kind === "task") {
      return Response.json({
        task: {
          id: 500,
          title: "List large web/src files",
          status: "open",
          next_owner: "builder-1",
          worktree_path: "/srv/work/ua-rust",
        },
      });
    }
    if (tool === "dispatch_task") {
      dispatchCalls.push(args);
      return Response.json(
        { status: "approval_required", approval_id: 901, tool: "dispatch_task" },
        { status: 202 },
      );
    }
    return Response.json({});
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
  const plans = createRoute({
    getParentRoute: () => root,
    path: "/plans",
    validateSearch: (raw: Record<string, unknown>): PlansSearch => validatePlansSearch(raw),
    component: function PlansStub() {
      const navigate = plans.useNavigate();
      const search = parsePlansSearch(plans.useSearch() as Record<string, unknown>);
      return (
        <PlansPage
          search={search}
          onSearch={(next) =>
            void navigate({ search: parsePlansSearch(next as unknown as Record<string, unknown>) })
          }
        />
      );
    },
  });
  const planDetail = createRoute({
    getParentRoute: () => root,
    path: "/plans/$id",
    component: function PlanDetailStub() {
      const { id } = planDetail.useParams();
      return <PlanDetailPage key={id} id={id} />;
    },
  });
  const agents = createRoute({
    getParentRoute: () => root,
    path: "/agents",
    validateSearch: (raw: Record<string, unknown>): AgentsSearch => validateAgentsSearch(raw),
    component: function AgentsStub() {
      const search = parseAgentsSearch(agents.useSearch() as Record<string, unknown>);
      return <AgentsPage search={search} />;
    },
  });
  const work = createRoute({
    getParentRoute: () => root,
    path: "/work",
    component: () => <div>Work destination</div>,
  });
  const approvals = createRoute({
    getParentRoute: () => root,
    path: "/approvals",
    component: () => <NeedsYouQueue pollMs={false} />,
  });
  const approvalDetail = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: () => <div>Approval destination</div>,
  });
  const runDetail = createRoute({
    getParentRoute: () => root,
    path: "/runs/$id",
    component: () => <div>Run destination</div>,
  });

  const router = createRouter({
    routeTree: root.addChildren([plans, planDetail, agents, work, approvals, approvalDetail, runDetail]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });

  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, client };
}

it("helper functions validate proposal ids, timeouts, edits, and Start prefill links", () => {
  expect(isWorkProposalId("wp_0123456789ab")).toBe(true);
  expect(isWorkProposalId("plan-alpha")).toBe(false);
  expect(isWorkProposalId("wp_0123456789AB")).toBe(false);
  expect(formatTimeoutLimit(180)).toBe("3 min (180 s)");
  expect(formatTimeoutLimit(45)).toBe("45 s");

  const item = sampleProposal().items[0]!;
  expect(buildStartFromPlanSearch({ ...item, status: "approved", task_id: 500 })).toEqual({
    start_agent: "builder-1",
    start_task: 500,
    start_node: "workstation",
    start_backend: "agy",
    start_cwd: "/srv/work/ua-rust",
    start_timeout: 180,
  });

  const badCwd = buildProposalItemEdits(item, {
    title: item.title,
    notes: item.notes,
    priority: item.priority,
    hasPlannedRun: true,
    agent: "builder-1",
    node: "workstation",
    backend: "agy",
    cwd: "relative/path",
    timeoutText: "180",
  });
  expect(badCwd.ok).toBe(false);

  const cleared = buildProposalItemEdits(item, {
    title: item.title,
    notes: item.notes,
    priority: item.priority,
    hasPlannedRun: false,
    agent: "",
    node: "",
    backend: "agy",
    cwd: "",
    timeoutText: "180",
  });
  expect(cleared).toEqual({ ok: true, edits: { clear_planned_run: true } });
});

it("lists Proposed plans on PlansPage as plain text and opens detail view", async () => {
  openApp("/ui/app/plans");
  const section = await screen.findByRole("region", { name: "Proposed plans" });
  const link = await within(section).findByRole("link", { name: /Audit <script>alert\(1\)<\/script> frontend/ });
  expect(link.getAttribute("href")).toBe(`/ui/app/plans/${PID}`);
  expect(document.querySelector("script")).toBeNull();
  expect(within(section).getByText(/Check the ten largest files/)).toBeTruthy();
  expect(within(section).getByText("2 pending")).toBeTruthy();

  fireEvent.click(link);
  expect(await screen.findByRole("heading", { level: 1, name: /Audit <script>alert\(1\)<\/script> frontend/ })).toBeTruthy();
  expect(screen.getByText(/Approving creates tasks only — nothing starts automatically\./)).toBeTruthy();
  expect(screen.getByText(/Inspect <b>web\/src<\/b> and report sizes\./)).toBeTruthy();
  expect(screen.getByText("/srv/work/ua-rust")).toBeTruthy();
  expect(screen.getByText("3 min (180 s)")).toBeTruthy();
  expect(document.querySelector("script")).toBeNull();
});

it("approves one item, edits then approves, rejects, and links approved items to task and pre-filled Start preview", async () => {
  openApp(`/ui/app/plans/${PID}`);
  const item1 = await screen.findByRole("article", { name: /#1.*List large web\/src files/ });

  // Edit item #1 and save edits & approve.
  fireEvent.click(within(item1).getByRole("button", { name: "Edit" }));
  const editForm = screen.getByRole("form", { name: "Edit proposed task #1" });
  fireEvent.change(within(editForm).getByLabelText("Time limit (seconds, 1-21600)"), {
    target: { value: "300" },
  });
  fireEvent.click(within(editForm).getByRole("button", { name: "Save edits & approve" }));

  expect(await screen.findByText(/Approved and created task #500\. Nothing has started yet\./)).toBeTruthy();
  expect(decideCalls[0]).toEqual({
    proposal_id: PID,
    decisions: [
      {
        index: 0,
        approve: true,
        edits: {
          planned_run: {
            agent: "builder-1",
            node: "workstation",
            backend: "agy",
            cwd: "/srv/work/ua-rust",
            timeout_s: 300,
          },
        },
      },
    ],
  });

  // Reject item #2.
  const item2 = screen.getByRole("article", { name: /#2.*Write manual notes/ });
  fireEvent.click(within(item2).getByRole("button", { name: "Reject" }));
  expect(await screen.findByText("Rejected 1 task from this plan.")).toBeTruthy();

  // Approved item #1 links to /work?task=500 AND to /agents Start pre-filled with the edited planned run!
  const openTaskLink = within(item1).getByRole("link", { name: "Open task #500" });
  expect(openTaskLink.getAttribute("href")).toBe("/ui/app/work?task=500");

  const startLink = within(item1).getByRole("link", { name: "Start this task" });
  fireEvent.click(startLink);

  // AgentsPage opens Start panel pre-filled WITHOUT auto-submitting; clicking Preview start reaches DispatchPreview!
  const startSection = await screen.findByRole("region", { name: "Start builder-1" });
  expect(dispatchCalls).toHaveLength(0);
  expect((within(startSection).getByLabelText("Or task #") as HTMLInputElement).value).toBe("500");
  expect((within(startSection).getByLabelText("Node") as HTMLSelectElement).value).toBe("workstation");
  expect((within(startSection).getByLabelText("Backend") as HTMLSelectElement).value).toBe("agy");
  expect((within(startSection).getByLabelText("Folder") as HTMLSelectElement).value).toBe("/srv/work/ua-rust");
  expect((within(startSection).getByLabelText(/Time limit in seconds/) as HTMLInputElement).value).toBe("300");

  fireEvent.click(within(startSection).getByRole("button", { name: "Preview start" }));
  expect(await within(startSection).findByRole("button", { name: /Confirm/i })).toBeTruthy();
  expect(dispatchCalls).toHaveLength(1);
  expect(dispatchCalls[0]).toMatchObject({
    task_id: 500,
    agent: "builder-1",
    node: "workstation",
    backend: "agy",
    node_cwd: "/srv/work/ua-rust",
    node_timeout_s: 300,
    review_on_finish: true,
  });
});

it("approves all pending items in one call and states nothing started", async () => {
  openApp(`/ui/app/plans/${PID}`);
  fireEvent.click(await screen.findByRole("button", { name: "Approve all pending (2)" }));
  expect(
    await screen.findByText(/Approved and created 2 tasks \(#500, #501\)\. Nothing has started yet\./),
  ).toBeTruthy();
  expect(decideCalls).toEqual([
    {
      proposal_id: PID,
      decisions: [
        { index: 0, approve: true },
        { index: 1, approve: true },
      ],
    },
  ]);
});

it("shows a clear refusal banner (not dead buttons) when the caller cannot decide or cannot Start", async () => {
  // Non-decider profile (research) sees clear refusal on decision buttons.
  sessionBody = {
    ...sessionBody,
    profile: "research",
    enforce_profile: true,
    owner_dispatch_self_approve_enabled: false,
  };
  openApp(`/ui/app/plans/${PID}`);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("research");
  expect(alert.textContent).toContain("coordinator");
  expect((screen.getByRole("button", { name: "Approve all pending (2)" }) as HTMLButtonElement).disabled).toBe(true);

  cleanup();
  // Approved item when Start is unavailable shows disabled button + clear hint instead of a dead link.
  currentProposal = sampleProposal({
    status: "approved",
    items: [
      {
        ...sampleProposal().items[0]!,
        status: "approved",
        task_id: 500,
      },
    ],
  });
  sessionBody = {
    ...sessionBody,
    profile: "operator",
    enforce_profile: true,
    owner_dispatch_self_approve_enabled: true,
    ui_capabilities: { dispatch_task: false },
  };
  openApp(`/ui/app/plans/${PID}`);
  const startBtn = await screen.findByRole("button", { name: "Start this task" });
  expect((startBtn as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByText(/current profile \(operator\) does not include dispatch_task/i)).toBeTruthy();
  expect(screen.getByText(/coordinator/i)).toBeTruthy();
});

it("refreshes the proposal detail after a decide conflict so settled items do not keep live buttons", async () => {
  decideAnswer = () => {
    // Simulate the plan already being withdrawn or decided elsewhere before our click.
    currentProposal = {
      ...currentProposal,
      status: "withdrawn",
      items: currentProposal.items.map((it) => ({ ...it, status: "withdrawn" })),
    };
    return [409, { message: `work proposal ${PID} is withdrawn` }];
  };
  openApp(`/ui/app/plans/${PID}`);
  fireEvent.click(await screen.findByRole("button", { name: "Approve all pending (2)" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("is withdrawn");
  expect((await screen.findAllByText("withdrawn")).length).toBeGreaterThanOrEqual(2);
  expect(screen.queryByRole("button", { name: /Approve all pending/ })).toBeNull();
});

it("renders pending plans in NeedsYouQueue with Plan chip, pending count, plain-text goal, and Open plan link", async () => {
  openApp("/ui/app/approvals");
  expect(await screen.findByRole("heading", { name: "Waiting for you (1)" })).toBeTruthy();
  const card = screen.getByRole("article");
  expect(within(card).getByText("Plan")).toBeTruthy();
  expect(within(card).getByText("2 of 2 pending")).toBeTruthy();
  expect(within(card).getByText(/Check the ten largest files/).tagName).toBe("BDI");
  const openLink = within(card).getByRole("link", { name: "Open plan" });
  expect(openLink.getAttribute("href")).toBe(`/ui/app/plans/${PID}`);
});

it("displays a proposal stuck in approving as 'approval did not finish' on Plans and detail pages", async () => {
  currentProposal = sampleProposal({
    status: "approving",
    items: [
      {
        ...sampleProposal().items[0]!,
        status: "approving",
      },
    ],
  });
  openApp("/ui/app/plans");
  const section = await screen.findByRole("region", { name: "Proposed plans" });
  fireEvent.change(within(section).getByLabelText("Proposed status"), {
    target: { value: "all" },
  });
  expect(await within(section).findByText("approval did not finish")).toBeTruthy();

  fireEvent.click(within(section).getByRole("link", { name: /Audit <script>alert\(1\)<\/script> frontend/ }));
  expect(await screen.findByText(/Approval did not finish for one or more items/)).toBeTruthy();
});

it("keeps the item edit form open with typed values on invalid-input refusal and closes it on conflict", async () => {
  decideAnswer = () => [
    400,
    { message: "item 0 notes exceed the planned run prompt budget", reason_code: "invalid_argument" },
  ];
  openApp(`/ui/app/plans/${PID}`);
  const item1 = await screen.findByRole("article", { name: /#1.*List large web\/src files/ });
  fireEvent.click(within(item1).getByRole("button", { name: "Edit" }));
  const editForm = screen.getByRole("form", { name: "Edit proposed task #1" });
  const titleInput = within(editForm).getByLabelText("Task title") as HTMLInputElement;
  fireEvent.change(titleInput, { target: { value: "Edited title kept after 400" } });
  fireEvent.click(within(editForm).getByRole("button", { name: "Save edits & approve" }));

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("prompt budget");
  // Form stays open with typed draft intact.
  const stillOpen = screen.getByRole("form", { name: "Edit proposed task #1" });
  expect((within(stillOpen).getByLabelText("Task title") as HTMLInputElement).value).toBe(
    "Edited title kept after 400",
  );

  // Now simulate a 409 conflict: form closes and page refreshes to withdrawn.
  decideAnswer = () => {
    currentProposal = {
      ...currentProposal,
      status: "withdrawn",
      items: currentProposal.items.map((it) => ({ ...it, status: "withdrawn" })),
    };
    return [409, { message: `work proposal ${PID} is withdrawn` }];
  };
  fireEvent.click(within(stillOpen).getByRole("button", { name: "Save edits & approve" }));
  expect((await screen.findAllByText("withdrawn")).length).toBeGreaterThanOrEqual(2);
  expect(screen.queryByRole("form", { name: "Edit proposed task #1" })).toBeNull();
});

it("hides Approve and start when plan_start_approval_enabled is false or absent", async () => {
  sessionBody = { ...sessionBody, plan_start_approval_enabled: false };
  openApp(`/ui/app/plans/${PID}`);
  await screen.findByRole("button", { name: "Approve all pending (2)" });
  expect(screen.queryByRole("button", { name: /Approve and start/i })).toBeNull();
  expect(screen.queryByRole("button", { name: /Approve & start/i })).toBeNull();

  cleanup();
  const { plan_start_approval_enabled: _omit, ...withoutFlag } = sessionBody;
  sessionBody = withoutFlag;
  openApp(`/ui/app/plans/${PID}`);
  await screen.findByRole("button", { name: "Approve all pending (2)" });
  expect(screen.queryByRole("button", { name: /Approve and start/i })).toBeNull();
});

it("previews full prompts and approves starts with expected_preview_sha256", async () => {
  sessionBody = { ...sessionBody, plan_start_approval_enabled: true };
  decideAnswer = (params) => {
    const nextItems = currentProposal.items.map((it) =>
      it.index === 0
        ? { ...it, status: "approved", decided_by: "owner-1", task_id: 500 }
        : it,
    );
    currentProposal = {
      ...currentProposal,
      items: nextItems,
      starts: [
        {
          index: 0,
          task_id: 500,
          approval_id: 77,
          lead: "lead-1",
          agent: "builder-1",
          node: "workstation",
          state: "active",
          state_reason: null,
          run_id: null,
          expires_at: "2026-12-30T22:00:00Z",
          start_args: {
            task_id: 500,
            agent: "builder-1",
            node: "workstation",
            backend: "agy",
            node_cwd: "/srv/work/ua-rust",
            node_timeout_s: 180,
          },
        },
      ],
    };
    return [200, { ok: true, proposal: currentProposal, received_starts: params.starts }];
  };

  openApp(`/ui/app/plans/${PID}`);
  const batchBtn = await screen.findByRole("button", { name: "Approve and start (1)" });
  fireEvent.click(batchBtn);

  const previewRegion = await screen.findByRole("region", { name: "Approve and start preview" });
  expect(previewCalls).toHaveLength(1);
  expect(previewCalls[0]).toEqual({
    proposal_id: PID,
    decisions: [{ index: 0, approve: true }],
    valid_hours: 8,
  });
  expect(await within(previewRegion).findByText("sha-8h-v1")).toBeTruthy();
  expect(within(previewRegion).getByText("builder-1")).toBeTruthy();
  expect(within(previewRegion).getByText("/srv/work/ua-rust")).toBeTruthy();
  expect(within(previewRegion).getByText("3 min (180 s)")).toBeTruthy();
  expect(within(previewRegion).getByText(/Inspect <script>alert\(2\)<\/script> files\./)).toBeTruthy();
  expect(document.querySelector("script")).toBeNull();

  // Change valid hours to 4 and update preview before confirming.
  fireEvent.change(within(previewRegion).getByLabelText("Valid for (hours, 1-24)"), {
    target: { value: "4" },
  });
  fireEvent.click(within(previewRegion).getByRole("button", { name: "Update preview" }));
  expect(await within(previewRegion).findByText("sha-4h-v1")).toBeTruthy();
  expect(previewCalls).toHaveLength(2);
  expect(previewCalls[1]).toEqual({
    proposal_id: PID,
    decisions: [{ index: 0, approve: true }],
    valid_hours: 4,
  });

  // Confirm approve and start.
  fireEvent.click(within(previewRegion).getByRole("button", { name: "Confirm approve and start" }));
  expect(
    await screen.findByText(
      /Approved and created task #500 with 1 approved start \(valid 4 h\)\. Lead lead-1 was notified/,
    ),
  ).toBeTruthy();
  expect(decideCalls).toEqual([
    {
      proposal_id: PID,
      decisions: [{ index: 0, approve: true }],
      starts: { expected_preview_sha256: "sha-4h-v1", valid_hours: 4 },
    },
  ]);

  const startsSection = await screen.findByRole("region", { name: "Approved starts (1)" });
  expect(within(startsSection).getByText("active")).toBeTruthy();
  expect(within(startsSection).getByRole("link", { name: "Approval #77" }).getAttribute("href")).toBe(
    "/ui/app/approvals/77",
  );
});

it("refreshes the preview and asks again without auto-confirming on plan_start_preview_changed", async () => {
  sessionBody = { ...sessionBody, plan_start_approval_enabled: true };
  let previewRound = 0;
  previewAnswer = () => {
    previewRound += 1;
    return [
      200,
      {
        preview: {
          proposal_id: PID,
          lead: "lead-1",
          approver: "owner-1",
          valid_hours: 8,
          lease_seconds: 3600,
          max_live_per_plan: 2,
          review: "every result comes back to the approver",
          preview_sha256: `sha-round-${previewRound}`,
          starts: [
            {
              index: 0,
              title: "List large web/src files",
              agent: "builder-1",
              node: "workstation",
              backend: "agy",
              cwd: "/srv/work/ua-rust",
              timeout_s: 180,
              contract_digest: "a".repeat(64),
              launch_digest: "c".repeat(64),
              prompt: `Prompt round ${previewRound}`,
            },
          ],
        },
      },
    ];
  };
  let attempt = 0;
  decideAnswer = (params) => {
    attempt += 1;
    if (attempt === 1) {
      return [
        409,
        {
          reason_code: "plan_start_preview_changed",
          message: "what would start is no longer what was shown",
        },
      ];
    }
    currentProposal = {
      ...currentProposal,
      items: currentProposal.items.map((it) =>
        it.index === 0 ? { ...it, status: "approved", task_id: 500 } : it,
      ),
    };
    return [200, { ok: true, proposal: currentProposal, starts: params.starts }];
  };

  openApp(`/ui/app/plans/${PID}`);
  fireEvent.click(await screen.findByRole("button", { name: "Approve and start (1)" }));
  const previewRegion = await screen.findByRole("region", { name: "Approve and start preview" });
  expect(await within(previewRegion).findByText("sha-round-1")).toBeTruthy();

  // First confirm hits plan_start_preview_changed -> loads round 2 and waits for a new click.
  fireEvent.click(within(previewRegion).getByRole("button", { name: "Confirm approve and start" }));
  expect(await within(previewRegion).findByText(/changed since this preview was generated/)).toBeTruthy();
  expect(await within(previewRegion).findByText("sha-round-2")).toBeTruthy();
  expect(within(previewRegion).getByText("Prompt round 2")).toBeTruthy();
  expect(decideCalls).toHaveLength(1);

  // Second explicit click confirms with the new digest.
  fireEvent.click(within(previewRegion).getByRole("button", { name: "Confirm approve and start" }));
  expect(await screen.findByText(/Approved and created task #500 with 1 approved start/)).toBeTruthy();
  expect(decideCalls).toHaveLength(2);
  expect(decideCalls[1]).toEqual({
    proposal_id: PID,
    decisions: [{ index: 0, approve: true }],
    starts: { expected_preview_sha256: "sha-round-2", valid_hours: 8 },
  });
});

it("stops starts even when plan_start_approval_enabled is off and names already-running runs", async () => {
  sessionBody = { ...sessionBody, plan_start_approval_enabled: false };
  currentProposal = sampleProposal({
    status: "approved",
    items: [
      { ...sampleProposal().items[0]!, status: "approved", task_id: 500 },
      { ...sampleProposal().items[1]!, status: "approved", task_id: 501 },
    ],
    starts: [
      {
        index: 0,
        task_id: 500,
        approval_id: 77,
        lead: "lead-1",
        agent: "builder-1",
        node: "workstation",
        state: "active",
        state_reason: null,
        run_id: null,
        expires_at: "2026-12-30T22:00:00Z",
      },
      {
        index: 1,
        task_id: 501,
        approval_id: 78,
        lead: "lead-1",
        agent: "builder-1",
        node: "workstation",
        state: "spent",
        state_reason: null,
        run_id: "run-live-1",
        expires_at: "2026-12-30T22:00:00Z",
      },
    ],
  });
  stopStartsAnswer = () => {
    const nextStarts = [
      { ...currentProposal.starts![0]!, state: "stopped", state_reason: "approval_revoked" },
      currentProposal.starts![1]!,
    ];
    currentProposal = { ...currentProposal, starts: nextStarts };
    return [
      200,
      {
        ok: true,
        proposal_id: PID,
        stopped_tasks: [500],
        cancelled: [{ task_id: 502, run_id: "run-queued-2" }],
        running: [{ task_id: 501, run_id: "run-live-1" }],
        starts: nextStarts,
      },
    ];
  };

  openApp(`/ui/app/plans/${PID}`);
  const startsSection = await screen.findByRole("region", { name: "Approved starts (2)" });
  fireEvent.click(within(startsSection).getByRole("button", { name: "Stop starts" }));
  const confirmForm = within(startsSection).getByRole("form", { name: "Confirm stop starts" });
  fireEvent.change(within(confirmForm).getByPlaceholderText("Why these starts are being stopped"), {
    target: { value: "hold for review" },
  });
  fireEvent.click(within(confirmForm).getByRole("button", { name: "Confirm stop starts" }));

  expect(await within(startsSection).findByText(/1 unspent start revoked, 1 queued run cancelled/)).toBeTruthy();
  expect(stopStartsCalls).toEqual([{ proposal_id: PID, reason: "hold for review" }]);
  expect(within(startsSection).getByText(/Already running on a node/)).toBeTruthy();
  const runLinks = within(startsSection).getAllByRole("link", { name: /run-live-1/ });
  expect(runLinks.some((a) => a.getAttribute("href") === "/ui/app/runs/run-live-1")).toBe(true);
  expect(within(startsSection).getByText("stopped")).toBeTruthy();
  expect(within(startsSection).getByText("approval_revoked")).toBeTruthy();
});

it("disables Approve and start with a clear profile hint when approval_resolve is missing", async () => {
  sessionBody = {
    ...sessionBody,
    plan_start_approval_enabled: true,
    profile: "operator",
    ui_capabilities: {
      dispatch_task: false,
      approval_resolve: false,
      work_proposal_decide: true,
    },
  };
  openApp(`/ui/app/plans/${PID}`);
  const btn = await screen.findByRole("button", { name: "Approve and start (1)" });
  expect((btn as HTMLButtonElement).disabled).toBe(true);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("approval_resolve");
  expect(alert.textContent).toContain("coordinator");
});

it("disables Confirm until Update preview is clicked when hours change, and shows prompt length with expand toggle", async () => {
  sessionBody = { ...sessionBody, plan_start_approval_enabled: true };
  openApp(`/ui/app/plans/${PID}`);
  fireEvent.click(await screen.findByRole("button", { name: "Approve and start (1)" }));
  const previewRegion = await screen.findByRole("region", { name: "Approve and start preview" });
  expect(await within(previewRegion).findByText("sha-8h-v1")).toBeTruthy();

  // Prompt length and expand toggle are visible.
  expect(within(previewRegion).getByText(/Full prompt \(\d+ characters, scroll or expand to read all\)/)).toBeTruthy();
  const expandBtn = within(previewRegion).getByRole("button", { name: "Expand prompt" });
  fireEvent.click(expandBtn);
  expect(within(previewRegion).getByRole("button", { name: "Collapse prompt" })).toBeTruthy();

  // Typing different hours disables Confirm and asks to update preview first.
  const confirmBtn = within(previewRegion).getByRole("button", {
    name: "Confirm approve and start",
  }) as HTMLButtonElement;
  expect(confirmBtn.disabled).toBe(false);
  fireEvent.change(within(previewRegion).getByLabelText("Valid for (hours, 1-24)"), {
    target: { value: "2" },
  });
  expect(confirmBtn.disabled).toBe(true);
  expect(within(previewRegion).getByText(/Update preview first/i)).toBeTruthy();

  // Updating preview refreshes to 2 h and re-enables Confirm.
  fireEvent.click(within(previewRegion).getByRole("button", { name: "Update preview" }));
  expect(await within(previewRegion).findByText("sha-2h-v1")).toBeTruthy();
  const refreshedConfirm = within(previewRegion).getByRole("button", {
    name: "Confirm approve and start",
  }) as HTMLButtonElement;
  expect(refreshedConfirm.disabled).toBe(false);
});

it("discards the open start preview when the item edit form is modified after Save edits & preview start", async () => {
  sessionBody = { ...sessionBody, plan_start_approval_enabled: true };
  openApp(`/ui/app/plans/${PID}`);
  const item1 = await screen.findByRole("article", { name: /#1.*List large web\/src files/ });
  fireEvent.click(within(item1).getByRole("button", { name: "Edit" }));
  const editForm = screen.getByRole("form", { name: "Edit proposed task #1" });

  fireEvent.change(within(editForm).getByLabelText("Task title"), {
    target: { value: "First edited title" },
  });
  fireEvent.click(within(editForm).getByRole("button", { name: "Save edits & preview start" }));

  const previewRegion = await screen.findByRole("region", { name: "Approve and start preview" });
  expect(await within(previewRegion).findByText("First edited title")).toBeTruthy();

  // Changing any field in the edit form discards the stale preview immediately.
  fireEvent.change(within(editForm).getByLabelText("Task title"), {
    target: { value: "Second edited title" },
  });
  expect(screen.queryByRole("region", { name: "Approve and start preview" })).toBeNull();
  expect(within(editForm).getByText(/Preview cleared after editing/)).toBeTruthy();

  // Re-previewing picks up the second edit and confirms it cleanly.
  fireEvent.click(within(editForm).getByRole("button", { name: "Save edits & preview start" }));
  const freshPreview = await screen.findByRole("region", { name: "Approve and start preview" });
  expect(await within(freshPreview).findByText("Second edited title")).toBeTruthy();
  fireEvent.click(within(freshPreview).getByRole("button", { name: "Confirm approve and start" }));
  expect(await screen.findByText(/Approved and created task #500/)).toBeTruthy();
  expect(decideCalls[0]).toEqual({
    proposal_id: PID,
    decisions: [{ index: 0, approve: true, edits: { title: "Second edited title" } }],
    starts: { expected_preview_sha256: "sha-8h-v1", valid_hours: 8 },
  });
});

it("refreshes the proposal detail page live when a start_spent event arrives (#3495)", async () => {
  class FakeProposalEventSource extends EventTarget {
    static readonly CLOSED = 2;
    static instances: FakeProposalEventSource[] = [];
    readonly url: string;
    readyState = 0;
    onopen: ((ev: Event) => void) | null = null;
    onerror: ((ev: Event) => void) | null = null;
    closed = false;

    constructor(url: string) {
      super();
      this.url = url;
      FakeProposalEventSource.instances.push(this);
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
      this.readyState = FakeProposalEventSource.CLOSED;
    }
  }

  vi.stubGlobal("EventSource", FakeProposalEventSource);
  currentProposal = sampleProposal({
    status: "approved",
    items: [{ ...sampleProposal().items[0]!, status: "approved", task_id: 500 }],
    starts: [
      {
        index: 0,
        task_id: 500,
        approval_id: 77,
        lead: "lead-1",
        agent: "builder-1",
        node: "workstation",
        state: "active",
        state_reason: null,
        run_id: null,
        expires_at: "2026-12-30T22:00:00Z",
      },
    ],
  });

  openApp(`/ui/app/plans/${PID}`);
  const startsSection = await screen.findByRole("region", { name: "Approved starts (1)" });
  expect(within(startsSection).getByText("active")).toBeTruthy();
  expect(FakeProposalEventSource.instances).toHaveLength(1);
  const src = FakeProposalEventSource.instances[0]!;
  expect(src.url).toContain("agent.work_proposal.start_spent");

  src.emitOpen();
  expect(await screen.findByText("Live")).toBeTruthy();

  // Simulate the lead spending the start, then hub emitting start_spent.
  currentProposal = {
    ...currentProposal,
    starts: [
      {
        ...currentProposal.starts![0]!,
        state: "spent",
        run_id: "run-live-9",
      },
    ],
  };
  src.emitChannel("agent.work_proposal.start_spent");

  // Debounced live refresh updates the start row to spent + run link without clicking Refresh.
  expect(
    await within(startsSection).findByText("spent", {}, { timeout: 4000 }),
  ).toBeTruthy();
  expect(
    within(startsSection).getByRole("link", { name: /run-live-9/ }).getAttribute("href"),
  ).toBe("/ui/app/runs/run-live-9");
});
