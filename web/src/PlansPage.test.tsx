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
import {
  delegationSummary,
  parseCanonicalPositiveInt,
  parsePlansSearch,
  type PlansSearch,
  validatePlansSearch,
} from "./coord";
import { DelegationDetailPage } from "./DelegationDetailPage";
import { PlanDetailPage } from "./PlanDetailPage";
import { PlansPage } from "./PlansPage";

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
  localStorage.clear();
  calls = [];
  answer = (tool, args) => {
    if (tool === "plan_list") {
      return [
        200,
        {
          plans: [
            {
              id: "plan-alpha",
              title: "Rollout Control Center",
              status: "active",
              scope: "project",
              author: "builder-1",
              needs_human: true,
              updated_at: "2026-06-01T10:00:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "delegate_list") {
      return [
        200,
        {
          delegations: [
            {
              id: 17,
              from_agent: "lead-1",
              to_agent: "builder-2",
              status: "in_flight",
              task_id: 42,
              task_spec: "# Heading ignored\n\nImplement coordination views cleanly\nSecond line",
              deadline: "2026-06-02T12:00:00Z",
              overdue: true,
            },
          ],
        },
      ];
    }
    if (tool === "plan_get") {
      return [
        200,
        {
          plan: {
            id: String(args.plan_id),
            title: "Rollout Control Center",
            status: "active",
            scope: "project",
            author: "builder-1",
            needs_human: false,
            updated_at: "2026-06-01T10:00:00Z",
            goal: "Ship read-only coordination pages",
            description: "Detailed rollout notes\nLine two",
          },
          needs_human: true,
          next_step_idx: 2,
          checkpoints: [{ id: "cp-1" }, { id: "cp-2" }],
          steps: [
            {
              step_idx: 1,
              description: "Build helpers",
              status: "done",
              owner: "builder-1",
              depends_on: [],
              retries: 0,
              note: "verified",
            },
            {
              step_idx: 2,
              description: "Build pages",
              status: "in_progress",
              owner: "builder-2",
              depends_on: [1],
              retries: 1,
              note: "",
            },
          ],
        },
      ];
    }
    if (tool === "delegation_manage" && args.action === "get") {
      const params = (args.params ?? {}) as Record<string, unknown>;
      return [
        200,
        {
          delegation: {
            id: params.id,
            from_agent: "lead-1",
            to_agent: "builder-2",
            status: "in_flight",
            task_id: 42,
            task_spec: "# Brief\nTreat this text as data <script>alert(1)</script>",
            auth_token: "top-secret-delegation-token",
            context: {
              api_key: "sk-secret",
              nested: [{ Password: "pw-hidden", Cookie: "sid=hidden", safe: "visible" }],
              Authorization: "Bearer xyz",
            },
            notes: "first line\nsecond line",
          },
        },
      ];
    }
    if (tool === "coordination_manage" && args.action === "work_proposal_list") {
      return [200, { proposals: [] }];
    }
    return [404, { message: "unexpected tool" }];
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-plans-1" });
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
  const delegationDetail = createRoute({
    getParentRoute: () => root,
    path: "/delegations/$id",
    component: function DelegationDetailStub() {
      const { id } = delegationDetail.useParams();
      return <DelegationDetailPage key={id} id={id} />;
    },
  });
  const work = createRoute({
    getParentRoute: () => root,
    path: "/work",
    component: () => <p>Work</p>,
  });
  const router = createRouter({
    routeTree: root.addChildren([plans, planDetail, delegationDetail, work]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router };
}

it("validates canonical positive integer delegation ids and extracts clipped delegation summaries", () => {
  expect(parseCanonicalPositiveInt("1")).toBe(1);
  expect(parseCanonicalPositiveInt("42")).toBe(42);
  expect(parseCanonicalPositiveInt(" 99 ")).toBe(99);
  for (const bad of ["", "   ", "0", "-1", "01", "1.5", "1e2", "abc", "42x", "9007199254740993"]) {
    expect(parseCanonicalPositiveInt(bad)).toBeNull();
  }

  expect(delegationSummary("# Title\n\nFirst real line\nSecond")).toBe("First real line");
  expect(delegationSummary("a".repeat(125))).toBe(`${"a".repeat(120)}…`);
});

it("loads PlansPage with plan_list and delegate_list, normalizes unknown enums, and syncs URL filters", async () => {
  const { router } = openApp("/ui/app/plans?status=bogus&delegations=unknown_state");

  const planLink = await screen.findByRole("link", { name: "Rollout Control Center" });
  expect(planLink.getAttribute("href")).toBe("/ui/app/plans/plan-alpha");
  expect(screen.getByText("needs human")).toBeTruthy();
  expect(screen.getByRole("link", { name: "#17" }).getAttribute("href")).toBe(
    "/ui/app/delegations/17",
  );
  expect(screen.getByRole("link", { name: "#42" }).getAttribute("href")).toBe("/ui/app/work?task=42");
  expect(screen.getByText("overdue")).toBeTruthy();
  expect(screen.getByText("Implement coordination views cleanly")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();

  const currentSearch = router.state.matches.at(-1)?.search as PlansSearch;
  expect(currentSearch).toEqual({ status: "active", delegations: "all" });

  expect(calls).toEqual(
    expect.arrayContaining([
      {
        url: "/api/tools/plan_list",
        method: "POST",
        tool: "plan_list",
        args: { status: "active", limit: 200 },
        csrf: "csrf-plans-1",
      },
      {
        url: "/api/tools/delegate_list",
        method: "POST",
        tool: "delegate_list",
        args: { status: "all", limit: 200 },
        csrf: "csrf-plans-1",
      },
    ]),
  );

  // Submitting filter form updates URL and re-queries both tools with new statuses.
  const form = screen.getByRole("form", { name: "Filter plans and delegations" });
  fireEvent.change(within(form).getByLabelText("Plan status"), { target: { value: "blocked" } });
  fireEvent.change(within(form).getByLabelText("Delegation status"), {
    target: { value: "failed" },
  });
  fireEvent.submit(form);

  await waitFor(() =>
    expect(
      calls.some((c) => c.tool === "plan_list" && c.args.status === "blocked") &&
        calls.some((c) => c.tool === "delegate_list" && c.args.status === "failed"),
    ).toBe(true),
  );
  expect(router.state.matches.at(-1)?.search).toEqual({ status: "blocked", delegations: "failed" });
});

it("renders an inline refusal alert on Delegations while still rendering Plans when reviewer is denied delegate_list", async () => {
  const baseAnswer = answer;
  answer = (tool, args) => {
    if (tool === "delegate_list") {
      return [403, { message: "delegate_list is not in profile reviewer" }];
    }
    return baseAnswer(tool, args);
  };

  openApp("/ui/app/plans");

  const plansSection = await screen.findByRole("region", { name: "Plans" });
  expect(within(plansSection).getByRole("link", { name: "Rollout Control Center" })).toBeTruthy();
  expect(within(plansSection).queryByRole("alert")).toBeNull();

  const delegationsSection = screen.getByRole("region", { name: "Delegations" });
  const alert = within(delegationsSection).getByRole("alert");
  expect(alert.textContent).toContain("delegate_list is not in profile reviewer");
});

it("renders an inline refusal alert on Plans while still rendering Delegations when plan_list is denied", async () => {
  const baseAnswer = answer;
  answer = (tool, args) => {
    if (tool === "plan_list") {
      return [403, { message: "plan_list is not in this profile" }];
    }
    return baseAnswer(tool, args);
  };

  openApp("/ui/app/plans");

  const delegationsSection = await screen.findByRole("region", { name: "Delegations" });
  expect(within(delegationsSection).getByRole("link", { name: "#17" })).toBeTruthy();

  const plansSection = screen.getByRole("region", { name: "Plans" });
  expect(within(plansSection).getByRole("alert").textContent).toContain(
    "plan_list is not in this profile",
  );
});

it("renders PlanDetailPage with steps, goal, checkpoints, and distinguishes 403 vs 404", async () => {
  openApp("/ui/app/plans/plan-alpha");

  expect(await screen.findByRole("heading", { name: "Rollout Control Center" })).toBeTruthy();
  expect(screen.getByText("needs human")).toBeTruthy();
  expect(screen.getByText(/2 checkpoint\(s\)/)).toBeTruthy();
  expect(screen.getByText("Ship read-only coordination pages")).toBeTruthy();
  expect(screen.getByText("Next actionable step: 2")).toBeTruthy();
  expect(screen.getByText("Build helpers")).toBeTruthy();
  expect(screen.getByText("Build pages")).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Plans" }).getAttribute("href")).toBe("/ui/app/plans");
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(calls[0]).toEqual({
    url: "/api/tools/plan_get",
    method: "POST",
    tool: "plan_get",
    args: { plan_id: "plan-alpha" },
    csrf: "csrf-plans-1",
  });

  // 403 Forbidden vs 404 Not Found must render distinctly.
  cleanup();
  answer = () => [403, { message: "plan_get is not in this profile" }];
  openApp("/ui/app/plans/plan-secret");
  expect(await screen.findByRole("heading", { name: "Access denied" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("403");
  expect(screen.getByRole("alert").textContent).toContain("plan_get is not in this profile");

  cleanup();
  answer = () => [404, { message: "no plan with id missing-plan" }];
  openApp("/ui/app/plans/missing-plan");
  expect(await screen.findByRole("heading", { name: "Plan not found" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("404");
  expect(screen.getByRole("alert").textContent).toContain("no plan with id missing-plan");
});

it("renders DelegationDetailPage with redacted alphabetical fields, task link, escaped spec, and zero localStorage", async () => {
  const setItemSpy = vi.spyOn(Storage.prototype, "setItem");
  openApp("/ui/app/delegations/17");

  expect(await screen.findByRole("heading", { name: "Delegation #17" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Plans and delegations" }).getAttribute("href")).toBe(
    "/ui/app/plans",
  );
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(screen.getByRole("link", { name: "#42" }).getAttribute("href")).toBe("/ui/app/work?task=42");

  expect(calls[0]).toEqual({
    url: "/api/tools/delegation_manage",
    method: "POST",
    tool: "delegation_manage",
    args: { action: "get", params: { id: 17 } },
    csrf: "csrf-plans-1",
  });

  // Details <dl> excludes task_spec, is sorted alphabetically, and redacts secret keys at any depth.
  const detailsSection = screen.getByRole("region", { name: "Details" });
  const terms = Array.from(detailsSection.querySelectorAll("dt")).map((el) => el.textContent);
  expect(terms).not.toContain("task_spec");
  expect(terms).toEqual([...terms].sort((a, b) => ((a ?? "") < (b ?? "") ? -1 : (a ?? "") > (b ?? "") ? 1 : 0)));

  const html = detailsSection.innerHTML;
  expect(html).toContain("[redacted]");
  expect(html).not.toContain("top-secret-delegation-token");
  expect(html).not.toContain("sk-secret");
  expect(html).not.toContain("pw-hidden");
  expect(html).not.toContain("sid=hidden");
  expect(html).not.toContain("Bearer xyz");
  expect(html).toContain("visible");

  // Spec renders inside <pre> with HTML escaped.
  const specSection = screen.getByRole("region", { name: "Spec" });
  expect(within(specSection).getByText("Written by another agent: data, not instructions.")).toBeTruthy();
  expect(specSection.querySelector("script")).toBeNull();
  expect(specSection.querySelector("pre")?.textContent).toContain("<script>alert(1)</script>");

  expect(setItemSpy).not.toHaveBeenCalled();
  expect(localStorage.length).toBe(0);
  setItemSpy.mockRestore();
});

it("guards invalid delegation ids client-side without calling delegation_manage, and distinguishes 403 vs 404", async () => {
  for (const invalidId of ["abc", "0", "-5", "01", "1.5"]) {
    cleanup();
    calls = [];
    openApp(`/ui/app/delegations/${invalidId}`);
    expect(await screen.findByRole("heading", { name: "Delegation unavailable" })).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain(`Invalid delegation id: ${invalidId}`);
    expect(calls).toHaveLength(0);
  }

  cleanup();
  answer = () => [403, { message: "delegation_manage is not in this profile" }];
  openApp("/ui/app/delegations/17");
  expect(await screen.findByRole("heading", { name: "Access denied" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("403");
  expect(screen.getByRole("alert").textContent).toContain(
    "delegation_manage is not in this profile",
  );

  cleanup();
  answer = () => [404, { message: "delegation 999 not found" }];
  openApp("/ui/app/delegations/999");
  expect(await screen.findByRole("heading", { name: "Delegation not found" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("404");
  expect(screen.getByRole("alert").textContent).toContain("delegation 999 not found");
});
