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
let dispatchCalls: Array<Record<string, unknown>>;
let approvalDetailBody: Record<string, unknown>;

beforeEach(() => {
  localStorage.clear();
  decideCalls = [];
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
    profile: "coordinator",
    enforce_profile: true,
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

  const router = createRouter({
    routeTree: root.addChildren([plans, planDetail, agents, work, approvals]),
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
