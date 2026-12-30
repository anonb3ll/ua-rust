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
import { ComputationDetailPage } from "./ComputationDetailPage";
import { parseComputationsSearch, validateComputationsSearch } from "./computations";
import { ComputationsPage } from "./ComputationsPage";
import { createQueryClient } from "./router";

interface RecordedCall {
  tool: string;
  args: Record<string, unknown>;
  csrf: string | undefined;
}

let calls: RecordedCall[];
let toolResp: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  calls = [];
  toolResp = (tool) => {
    if (tool === "computation_list") return [200, { computations: [] }];
    return [404, { message: `unexpected tool ${tool}` }];
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    if (url === "/api/session") {
      return Response.json({
        identity: "operator",
        kind: "human",
        verified: true,
        auth: "cookie",
        csrf_token: "csrf-comp-1",
      });
    }
    if (url.startsWith("/api/tools/")) {
      const tool = decodeURIComponent(url.replace("/api/tools/", ""));
      const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      calls.push({ tool, args, csrf: headers["x-csrf-token"] });
      const [status, body] = toolResp(tool, args);
      return Response.json(body, { status });
    }
    return Response.json({ message: "not found" }, { status: 404 });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderComputations(initialPath: string) {
  const client = createQueryClient({ retry: false });
  const root = createRootRoute({ component: () => <Outlet /> });
  const listRoute = createRoute({
    getParentRoute: () => root,
    path: "/computations",
    validateSearch: (raw: Record<string, unknown>) => validateComputationsSearch(raw),
    component: function Computations() {
      const navigate = listRoute.useNavigate();
      const search = parseComputationsSearch(listRoute.useSearch() as Record<string, unknown>);
      return (
        <ComputationsPage
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseComputationsSearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });
  const detailRoute = createRoute({
    getParentRoute: () => root,
    path: "/computations/$id",
    component: function Detail() {
      const { id } = detailRoute.useParams();
      return <ComputationDetailPage key={id} id={id} />;
    },
  });
  const approvalRoute = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: function ApprovalStub() {
      const { id } = approvalRoute.useParams();
      return <h1>Approval stub {id}</h1>;
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([listRoute, detailRoute, approvalRoute]),
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("enforces all 4 display-gate states on list, filters by metric, and never auto-verifies", async () => {
  const pendingSentinel = "918273645546372";
  const failedSentinel = "827364519283746";

  toolResp = (tool, args) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-v",
              receipt_ulid: "01VERIFIED",
              metric: "tasks_open",
              semantic_model: "ops",
              semantic_model_version: "abcdef1234567890",
              as_of: "2026-12-27T10:00:00Z",
              attestation_status: "verified",
              scope_mode: "org",
            },
            {
              computation_id: "comp-s",
              receipt_ulid: "01STALE",
              metric: "tasks_stale",
              semantic_model: "ops",
              semantic_model_version: "1122334455667788",
              as_of: "2026-11-01T00:00:00Z",
              stale_after: "2026-12-01T00:00:00Z",
              warning: "definition updated since run",
              attestation_status: "stale",
              scope_mode: "org",
            },
            {
              computation_id: "comp-p",
              receipt_ulid: "01PENDING",
              metric: "tasks_pending",
              semantic_model: "ops",
              semantic_model_version: "aaaa1111bbbb2222",
              as_of: "2026-12-27T10:00:00Z",
              attestation_status: "pending",
              rows: [{ dimensions: {}, value: pendingSentinel }],
              scope_mode: "org",
            },
            {
              computation_id: "comp-f",
              receipt_ulid: "01FAILED",
              metric: "tasks_failed",
              semantic_model: "ops",
              semantic_model_version: "cccc3333dddd4444",
              as_of: "2026-12-27T10:00:00Z",
              attestation_status: "failed",
              mismatch_code: "result_commitment_mismatch",
              latest_verdict_id: "verd-fail-1",
              rows: [{ dimensions: {}, value: failedSentinel }],
              scope_mode: "org",
            },
          ],
        },
      ];
    }
    if (tool === "computation_get") {
      if (args.computation_id === "comp-v") {
        return [
          200,
          { attestation_status: "verified", rows: [{ dimensions: {}, value: 42 }] },
        ];
      }
      if (args.computation_id === "comp-s") {
        return [
          200,
          { attestation_status: "stale", rows: [{ dimensions: {}, value: 17 }] },
        ];
      }
    }
    return [404, { message: "unexpected" }];
  };

  renderComputations("/computations");

  const verifiedCard = await waitFor(() => {
    const el = document.getElementById("comp-comp-v");
    expect(el).not.toBeNull();
    return el!;
  });
  expect(within(verifiedCard).getByText("Attested")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(within(verifiedCard).getByText("abcdef123456")).toBeTruthy();
  expect(within(verifiedCard).getByText("42")).toBeTruthy();

  const staleCard = document.getElementById("comp-comp-s")!;
  expect(within(staleCard).getByText("Stale definition")).toBeTruthy();
  expect(within(staleCard).getByText("definition updated since run")).toBeTruthy();
  expect(within(staleCard).getByText("17")).toBeTruthy();
  expect(within(staleCard).getByText(/stale — re-verify before acting/)).toBeTruthy();
  expect(within(staleCard).getByRole("button", { name: "Verify now" })).toBeTruthy();

  const pendingCard = document.getElementById("comp-comp-p")!;
  expect(within(pendingCard).getByText("Unattested")).toBeTruthy();
  expect(within(pendingCard).getByText("Not yet attested")).toBeTruthy();
  expect(within(pendingCard).getByRole("button", { name: "Verify now" })).toBeTruthy();

  const failedCard = document.getElementById("comp-comp-f")!;
  const failedAlert = within(failedCard).getByRole("alert");
  expect(failedAlert.textContent).toContain("Attestation failed (result_commitment_mismatch)");
  expect(failedCard.textContent).toContain("receipt 01FAILED");
  expect(failedCard.textContent).toContain("verdict verd-fail-1");

  // Pending and failed sentinel values must NEVER appear in the DOM.
  expect(document.body.textContent).not.toContain(pendingSentinel);
  expect(document.body.textContent).not.toContain(failedSentinel);

  // computation_get only called for verified and stale; computation_verify NEVER called on mount!
  expect(calls.filter((c) => c.tool === "computation_get").map((c) => c.args.computation_id)).toEqual([
    "comp-v",
    "comp-s",
  ]);
  expect(calls.some((c) => c.tool === "computation_verify")).toBe(false);

  // Metric filter updates URL and passes metric to computation_list.
  fireEvent.change(screen.getByLabelText("Metric"), { target: { value: "tasks_open" } });
  fireEvent.click(screen.getByRole("button", { name: "Filter" }));
  await waitFor(() =>
    expect(calls.some((c) => c.tool === "computation_list" && c.args.metric === "tasks_open")).toBe(
      true,
    ),
  );
});

it("fails closed on list and detail when computation_get reveals tamper/failed status (#3383)", async () => {
  const tamperedSentinel = "777777777777777";
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-tampered",
              receipt_ulid: "01TAMPER",
              metric: "revenue_total",
              semantic_model: "finance",
              semantic_model_version: "1234567890abcdef",
              as_of: "2026-12-27T10:00:00Z",
              attestation_status: "verified",
              scope_mode: "org",
            },
          ],
        },
      ];
    }
    if (tool === "computation_get") {
      return [
        200,
        {
          computation_id: "comp-tampered",
          receipt_ulid: "01TAMPER",
          metric: "revenue_total",
          semantic_model: "finance",
          semantic_model_version: "1234567890abcdef",
          as_of: "2026-12-27T10:00:00Z",
          attestation_status: "failed",
          mismatch_code: "tampered_rows",
          latest_verdict: { verdict_id: "verd-tamper", mismatch_code: "tampered_rows" },
          rows: [{ dimensions: {}, value: tamperedSentinel }],
          verdicts: [
            {
              verdict_id: "verd-tamper",
              status: "failed",
              mismatch_code: "tampered_rows",
              attested_at: "2026-12-27T10:01:00Z",
              attester_version: "v1",
            },
          ],
        },
      ];
    }
    return [404, { message: "unexpected" }];
  };

  renderComputations("/computations");
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Attestation failed (tampered_rows)");
  expect(document.body.textContent).not.toContain(tamperedSentinel);

  // Detail page also refuses to render tampered rows or headline value.
  cleanup();
  renderComputations("/computations/comp-tampered");
  const detailAlert = await screen.findByRole("alert");
  expect(detailAlert.textContent).toContain("Attestation failed (tampered_rows)");
  expect(detailAlert.textContent).toContain("01TAMPER");
  expect(detailAlert.textContent).toContain("verd-tamper");
  expect(screen.queryByRole("heading", { name: /Attested result/ })).toBeNull();
  expect(document.body.textContent).not.toContain(tamperedSentinel);
});

it("renders detail metadata, attested result, verdicts, explicit Verify now with 202 ApprovalPending and 403 refusal", async () => {
  const detailPayload = {
    computation_id: "comp-detail-1",
    receipt_ulid: "01DETAIL",
    metric: "tasks_by_status",
    semantic_model: "work_v1",
    semantic_model_version: "deadbeef12345678",
    computation_sha256: "sha-comp-1",
    compiled_sql_sha256: "sha-sql-1",
    params_digest: "sha-params-1",
    result_commitment: "sha-commit-1",
    as_of: "2026-12-27T10:00:00Z",
    created_at: "2026-12-27T09:59:00Z",
    scope_mode: "org",
    point_in_time: "live",
    watermark: { seq: 100 },
    attestation_status: "verified",
    latest_verdict: { verdict_id: "verd-ok-1" },
    rows: [{ dimensions: {}, value: 99 }],
    verdicts: [
      {
        verdict_id: "verd-ok-1",
        status: "verified",
        mismatch_code: "",
        attested_at: "2026-12-27T10:00:05Z",
        attester_version: "1.0.0",
      },
    ],
  };

  let verifyResp: [number, unknown] = [202, { approval_id: 501, status: "pending" }];

  toolResp = (tool) => {
    if (tool === "computation_get") return [200, detailPayload];
    if (tool === "computation_verify") return verifyResp;
    return [404, { message: "unexpected" }];
  };

  renderComputations("/computations/comp-detail-1");
  expect(await screen.findByRole("heading", { name: /tasks_by_status/ })).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(screen.getByRole("heading", { name: "Attested result" })).toBeTruthy();
  expect(screen.getByText("99")).toBeTruthy();
  expect(screen.getByText("sha-comp-1")).toBeTruthy();
  expect(screen.getByText("sha-commit-1")).toBeTruthy();
  expect(screen.getByText("1.0.0")).toBeTruthy();

  // Never called on mount.
  expect(calls.some((c) => c.tool === "computation_verify")).toBe(false);

  // Explicit click hits 202 ApprovalPending -> pending banner linking to /approvals/501.
  fireEvent.click(screen.getByRole("button", { name: "Verify now" }));
  const banner = await screen.findByRole("status", { name: "Approval required" });
  expect(banner.textContent).toContain("approval #501 is pending");
  expect(screen.getByRole("link", { name: "Open approval #501" }).getAttribute("href")).toBe(
    "/approvals/501",
  );
  const verifyCall = calls.find((c) => c.tool === "computation_verify")!;
  expect(verifyCall.csrf).toBe("csrf-comp-1");
  expect(verifyCall.args).toEqual({ computation_id: "comp-detail-1" });

  // 403 refusal shows inline alert without dropping session.
  verifyResp = [403, { message: "profile denied computation_verify" }];
  fireEvent.click(screen.getByRole("button", { name: "Verify now" }));
  const errAlert = await screen.findByRole("alert");
  expect(errAlert.textContent).toContain("profile denied computation_verify");

  // Failed attestation verdict from computation_verify uses danger alert styling, not ok status.
  verifyResp = [200, { status: "failed", mismatch_code: "hash_mismatch" }];
  fireEvent.click(screen.getByRole("button", { name: "Verify now" }));
  const failAlert = await screen.findByRole("alert");
  expect(failAlert.textContent).toContain("Computation attestation failed; value withheld.");
  expect(failAlert.className).toContain("text-danger");
});

it("renders Computation unavailable on detail 404/403 and withholds pending detail rows", async () => {
  const pendingDetailSentinel = "555555555555555";
  toolResp = () => [
    200,
    {
      computation_id: "comp-pend-d",
      receipt_ulid: "01PEND",
      metric: "open_tasks",
      semantic_model: "ops",
      semantic_model_version: "1111222233334444",
      as_of: "2026-12-27T10:00:00Z",
      attestation_status: "pending",
      rows: [{ dimensions: {}, value: pendingDetailSentinel }],
      verdicts: [],
    },
  ];
  renderComputations("/computations/comp-pend-d");
  expect(await screen.findByText(/Not yet attested — headline value withheld/)).toBeTruthy();
  expect(screen.queryByRole("heading", { name: /Attested result/ })).toBeNull();
  expect(document.body.textContent).not.toContain(pendingDetailSentinel);

  cleanup();
  toolResp = () => [404, { message: "computation not found" }];
  renderComputations("/computations/missing-c");
  expect(await screen.findByRole("heading", { name: "Computation unavailable" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Computations" }).getAttribute("href")).toBe(
    "/computations",
  );

  cleanup();
  toolResp = () => [403, { message: "profile denied computation_get" }];
  renderComputations("/computations/denied-c");
  expect(await screen.findByRole("heading", { name: "Computation unavailable" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("profile denied computation_get");
});

it("rethrows 401 out of Promise.allSettled to clear signed-out cache while keeping 403 fail-closed (#3387)", async () => {
  // First: 403 on computation_get for one verified card leaves cache intact and withholds value.
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-1",
              receipt_ulid: "01C1",
              metric: "tasks_open",
              semantic_model: "ops",
              semantic_model_version: "aaaa111122223333",
              as_of: "2026-12-27T10:00:00Z",
              attestation_status: "verified",
              scope_mode: "org",
            },
          ],
        },
      ];
    }
    if (tool === "computation_get") {
      return [403, { message: "profile denied computation_get" }];
    }
    return [404, {}];
  };

  const first = renderComputations("/computations");
  first.client.setQueryData(["memory", "note", "keep-me"], { id: "keep-me" });
  expect(await screen.findByText("Attested")).toBeTruthy();
  expect(
    await screen.findByText(/Value could not be loaded \(profile denied computation_get\)\./),
  ).toBeTruthy();
  expect(first.client.getQueryData(["memory", "note", "keep-me"])).toBeTruthy();

  // Second: 401 on computation_get inside Promise.allSettled must rethrow and clear cache!
  cleanup();
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-1",
              receipt_ulid: "01C1",
              metric: "tasks_open",
              semantic_model: "ops",
              semantic_model_version: "aaaa111122223333",
              as_of: "2026-12-27T10:00:00Z",
              attestation_status: "verified",
              scope_mode: "org",
            },
          ],
        },
      ];
    }
    if (tool === "computation_get") {
      return [401, { message: "session expired" }];
    }
    return [404, {}];
  };

  const second = renderComputations("/computations");
  second.client.setQueryData(["memory", "note", "secret-note"], { id: "secret-note" });
  await waitFor(() => {
    expect(second.client.getQueryData(["memory", "note", "secret-note"])).toBeUndefined();
    expect(second.client.getQueryData(["session"])).toBeNull();
  });
});
