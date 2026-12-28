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
  costsApiHref,
  type CostsSearch,
  formatMicroUsd,
  microusdDecimalString,
  parseCostsSearch,
  validateCostsSearch,
} from "./costs";
import { CostsPage } from "./CostsPage";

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
    if (tool === "cost_rollup") {
      return [
        200,
        {
          org_id: "default",
          scope: "org",
          since: "2026-06-01T00:00:00Z",
          until: "2026-07-01T00:00:00Z",
          totals: {
            events: 5,
            runs: 3,
            priced_microusd: 12_500,
            unknown_cost_runs: 1,
            incomplete_runs: 2,
            cost_complete: false,
            input_tokens: 1200,
            output_tokens: 340,
            cache_read_tokens: 500,
            cache_write_tokens: 100,
            reasoning_tokens: 50,
          },
          groups: [
            {
              key: "agent-1",
              agent_label: "builder-1",
              events: 3,
              runs: 2,
              priced_microusd: 12_500,
              unknown_cost_runs: 0,
              incomplete_runs: 0,
              cost_complete: true,
              input_tokens: 800,
              output_tokens: 240,
              cache_read_tokens: 500,
              cache_write_tokens: 100,
              reasoning_tokens: 50,
            },
            {
              key: "",
              agent_label: "",
              events: 2,
              runs: 1,
              priced_microusd: 0,
              unknown_cost_runs: 1,
              incomplete_runs: 1,
              cost_complete: false,
              input_tokens: 400,
              output_tokens: 100,
              cache_read_tokens: 0,
              cache_write_tokens: 0,
              reasoning_tokens: 0,
            },
          ],
        },
      ];
    }
    return [404, { message: "unexpected tool" }];
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-costs-1" });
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

function openCosts(initialPath: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const costs = createRoute({
    getParentRoute: () => root,
    path: "/costs",
    validateSearch: (raw: Record<string, unknown>): CostsSearch => validateCostsSearch(raw),
    component: function CostsStub() {
      const navigate = costs.useNavigate();
      const search = parseCostsSearch(costs.useSearch() as Record<string, unknown>);
      return (
        <CostsPage
          search={search}
          onSearch={(next) =>
            void navigate({ search: parseCostsSearch(next as unknown as Record<string, unknown>) })
          }
        />
      );
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([costs]),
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

it("matches ua_cost::format_microusd and microusd_decimal_string byte-for-byte", () => {
  expect(formatMicroUsd(0)).toBe("$0.00");
  expect(formatMicroUsd(12_500)).toBe("$0.0125");
  expect(formatMicroUsd(5_000_000)).toBe("$5.00");
  expect(formatMicroUsd(1)).toBe("$0.000001");
  expect(formatMicroUsd(100_000)).toBe("$0.10");
  expect(formatMicroUsd(1_230_000)).toBe("$1.23");
  expect(formatMicroUsd(-12_500)).toBe("-$0.0125");
  expect(formatMicroUsd(-5_000_000)).toBe("-$5.00");
  expect(formatMicroUsd(123_456_789_012n)).toBe("$123456.789012");
  expect(microusdDecimalString(12_500)).toBe("0.0125");
  expect(microusdDecimalString(-1)).toBe("-0.000001");

  expect(
    costsApiHref({
      group_by: "agent",
      since: "2026-06-01T00:00:00Z",
      until: "2026-07-01T00:00:00Z",
    }),
  ).toBe(
    "/api/costs?group_by=agent&since=2026-06-01T00%3A00%3A00Z&until=2026-07-01T00%3A00%3A00Z",
  );
});

it("calls cost_rollup, normalizes unknown group_by, encodes JSON API href, and displays incomplete-run indicators", async () => {
  const { router } = openCosts(
    "/ui/app/costs?group_by=bogus&since=2026-06-01T00:00:00Z&until=2026-07-01T00:00:00Z",
  );

  expect(
    await screen.findByText(
      /Read-only spend rollups from the cost ledger \(integer micro-USD; unpriced runs stay marked incomplete, never \$0\)\./,
    ),
  ).toBeTruthy();

  expect(screen.getByRole("link", { name: "JSON API" }).getAttribute("href")).toBe(
    "/api/costs?group_by=org&since=2026-06-01T00%3A00%3A00Z&until=2026-07-01T00%3A00%3A00Z",
  );
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/costs");

  // Unknown group_by normalized to "org".
  expect(router.state.matches.at(-1)?.search).toEqual({
    group_by: "org",
    since: "2026-06-01T00:00:00Z",
    until: "2026-07-01T00:00:00Z",
  });
  expect(calls[0]).toEqual({
    url: "/api/tools/cost_rollup",
    method: "POST",
    tool: "cost_rollup",
    args: {
      group_by: "org",
      since: "2026-06-01T00:00:00Z",
      until: "2026-07-01T00:00:00Z",
    },
    csrf: "csrf-costs-1",
  });

  // Totals and per-group rows show formatted micro-USD and complete/incomplete badges.
  expect(await screen.findByText("builder-1 (agent-1)")).toBeTruthy();
  expect(screen.getAllByText("$0.0125").length).toBeGreaterThanOrEqual(2);
  expect(screen.getByText("(none)")).toBeTruthy();
  expect(screen.getByText("complete")).toBeTruthy();
  expect(screen.getByText("incomplete")).toBeTruthy();

  const tables = screen.getAllByRole("table");
  expect(tables).toHaveLength(2);
  const badChips = tables[0]!.querySelectorAll(".chip-bad");
  expect(Array.from(badChips).map((el) => el.textContent)).toEqual(["1", "2"]);

  // Updating the form updates URL, tool args, and JSON API href.
  const form = screen.getByRole("form", { name: "Filter costs" });
  fireEvent.change(within(form).getByLabelText("Group by"), { target: { value: "model" } });
  fireEvent.change(within(form).getByLabelText("Since (RFC 3339)"), { target: { value: "" } });
  fireEvent.change(within(form).getByLabelText("Until (RFC 3339)"), { target: { value: "" } });
  fireEvent.submit(form);

  await waitFor(() =>
    expect(calls.some((c) => c.tool === "cost_rollup" && c.args.group_by === "model")).toBe(true),
  );
  expect(screen.getByRole("link", { name: "JSON API" }).getAttribute("href")).toBe(
    "/api/costs?group_by=model",
  );
});

it("renders empty window message and inline alert on 403 refusal", async () => {
  answer = () => [
    200,
    {
      org_id: "default",
      scope: "own",
      since: "2026-06-01T00:00:00Z",
      until: "2026-07-01T00:00:00Z",
      totals: { priced_microusd: 0, runs: 0, unknown_cost_runs: 0, incomplete_runs: 0 },
      groups: [],
    },
  ];
  openCosts("/ui/app/costs");
  expect(await screen.findByText("No cost events in this window.")).toBeTruthy();

  cleanup();
  answer = () => [403, { message: "cost_rollup is not in this profile" }];
  openCosts("/ui/app/costs");
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("cost_rollup is not in this profile");
});
