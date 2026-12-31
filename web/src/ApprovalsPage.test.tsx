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
import { ApprovalDetailPage } from "./ApprovalDetailPage";
import { ApprovalsPage } from "./ApprovalsPage";
import {
  type ApprovalDetailResponse,
  type ApprovalListRow,
  type ApprovalsListResponse,
  type ReusablePass,
  resetApprovalsCache,
} from "./approvals";
import { DispatchPreview } from "./DispatchPreview";
import { connectApprovalsLive } from "./live";

class FakeEventSource extends EventTarget {
  static CLOSED = 2;
  static instances: FakeEventSource[] = [];
  readyState = 0;
  closed = false;
  onopen: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  constructor(readonly url: string) {
    super();
    FakeEventSource.instances.push(this);
  }
  emitOpen() {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }
  emitOffline() {
    this.readyState = FakeEventSource.CLOSED;
    this.onerror?.(new Event("error"));
  }
  close() {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }
}

interface RecordedReq {
  url: string;
  method: string;
  body: Record<string, unknown> | null;
  csrf: string | undefined;
}

const pendingRow = (id: number, over: Partial<ApprovalListRow> = {}): ApprovalListRow => ({
  id,
  tool: "task_add",
  status: "pending",
  requested_by: "builder-1",
  created_at: "2026-12-20T12:00:00Z",
  caller_provenance: {
    source: "http_header",
    client_name: "My-IDE-Client",
    client_version: "2.3.4",
    harness: "cursor",
  },
  ...over,
});

const reusablePassRow = (id: number, over: Partial<ReusablePass> = {}): ReusablePass => ({
  id,
  source_approval_id: 10,
  tool: "task_add",
  requester_label: "builder-1",
  scope_kind: "session",
  use_count: 1,
  max_uses: 5,
  approved_by: "operator",
  approved_transport: "ui",
  expires_at: "2026-12-21T12:00:00Z",
  ...over,
});

/** What `needs_you` answers when nothing waits. */
const emptyQueue = { rows: [], total: 0, complete: true, sources: {} };

let listResp: [number, unknown];
let detailResp: (id: string) => [number, unknown];
let actionApprovalResp: (body: Record<string, unknown>) => [number, unknown];
let actionPassResp: (body: Record<string, unknown>) => [number, unknown];
let toolResp: (tool: string, args: Record<string, unknown>) => [number, unknown];
let reqs: RecordedReq[];

beforeEach(() => {
  resetApprovalsCache();
  FakeEventSource.instances = [];
  reqs = [];

  const defaultList: ApprovalsListResponse = {
    pending: [
      pendingRow(1),
      pendingRow(2, { tool: "profile_definition_put", caller_provenance: null }),
    ],
    approved_unconsumed: [
      {
        id: 10,
        tool: "task_add",
        status: "approved",
        requested_by: "builder-1",
        created_at: "2026-12-20T10:00:00Z",
        resolved_by: "operator",
        resolved_at: "2026-12-20T10:05:00Z",
        resolved_transport: "ui",
        expires_at: "2026-12-20T14:05:00Z",
      },
    ],
    reusable_passes: [reusablePassRow(7)],
    expired_passes: [
      {
        id: 9,
        tool: "task_add",
        status: "approved",
        requested_by: "builder-1",
        created_at: "2026-12-19T10:00:00Z",
        resolved_by: "operator",
        resolved_at: "2026-12-19T10:05:00Z",
        resolved_transport: null,
        expires_at: "2026-12-19T14:05:00Z",
      },
    ],
    expired_passes_total: 1,
    expired_passes_truncated: false,
    gated_tools: ["task_add", "profile_definition_put"],
    pass_ttl_hours: 4,
  };

  listResp = [200, defaultList];
  detailResp = (id) => {
    const row: ApprovalDetailResponse = {
      id: Number(id),
      tool: "profile_definition_put",
      status: "pending",
      requested_by: "builder-1",
      created_at: "2026-12-20T12:00:00Z",
      caller_provenance: {
        source: "http_header",
        client_name: "My-IDE-Client",
        client_version: "2.3.4",
        harness: "cursor",
      },
      gate: { kind: "always_gated", label: "Tool always needs a human approval" },
      payload: { name: "cfg-base", definition: { mode: "allow_list", allow_tools: ["task_list", "task_claim"] } },
      display: {
        diff: "+ tool: task_claim\n--- affected child profile: cfg-child",
        lines_added: 2,
        lines_removed: 0,
      },
      pass: { state: "none", expires_at: null },
      approver: { may_approve: "yes", reason: "you may approve this request" },
    };
    return [200, row];
  };
  actionApprovalResp = (body) => [200, { ok: true, id: body.id, status: body.decision === "deny" ? "denied" : "approved" }];
  actionPassResp = (body) => [200, { ok: true, reusable_pass: { id: body.id, status: "revoked" } }];
  toolResp = (tool) => {
    if (tool === "computation_list") return [200, { computations: [] }];
    return [200, emptyQueue];
  };

  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;
    if (url === "/api/session") {
      return Response.json({
        identity: "operator",
        kind: "human",
        verified: true,
        auth: "cookie",
        csrf_token: "csrf-tok-1",
      });
    }
    reqs.push({ url, method, body, csrf: headers["x-csrf-token"] });
    if (url === "/api/approvals") {
      const [status, data] = listResp;
      return Response.json(data, { status });
    }
    if (url.startsWith("/api/approvals/")) {
      const id = url.replace("/api/approvals/", "");
      const [status, data] = detailResp(id);
      return Response.json(data, { status });
    }
    if (url === "/api/action/approval") {
      const [status, data] = actionApprovalResp(body ?? {});
      return Response.json(data, { status });
    }
    if (url === "/api/action/approval-pass") {
      const [status, data] = actionPassResp(body ?? {});
      return Response.json(data, { status });
    }
    if (url.startsWith("/api/tools/")) {
      const tool = url.replace("/api/tools/", "");
      const [status, data] = toolResp(tool, body ?? {});
      return Response.json(data, { status });
    }
    return Response.json({ error: `unexpected ${url}` }, { status: 404 });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function renderRoute(initialPath: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const listRoute = createRoute({
    getParentRoute: () => root,
    path: "/approvals",
    component: ApprovalsPage,
  });
  const detailRoute = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: function Detail() {
      const { id } = detailRoute.useParams();
      return <ApprovalDetailPage key={id} id={id} />;
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([listRoute, detailRoute]),
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("renders pending count, provenance labels (never internal), passes and gated tools", async () => {
  renderRoute("/approvals");
  const heading = await screen.findByRole("heading", { name: "Pending approvals (2)" });
  expect(heading.textContent).toBe("Pending approvals (2)");
  expect(heading.querySelector(".chip")).toBeNull();

  // Provenance explicitly labelled Client-asserted (unverified); missing row shows unknown, never internal.
  expect(screen.getAllByText(/Client-asserted \(unverified\):/)).toHaveLength(2);
  expect(screen.getByText("My-IDE-Client/2.3.4 (harness: cursor) via http_header")).toBeTruthy();
  const card2 = document.getElementById("approval-2")!;
  expect(card2.textContent).toContain("unknown");
  expect(card2.textContent).not.toContain("internal");

  // Live passes, reusable passes, and expired passes sections render.
  expect(screen.getByRole("heading", { name: "Live passes (1)" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Active reusable passes (1)" })).toBeTruthy();
  expect(screen.getByText("1 / 5")).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Expired passes (1)" })).toBeTruthy();
  expect(screen.getByText(/An approved pass lasts 4 hours/)).toBeTruthy();
  // No attestation receipt strip when computation_list returns empty.
  expect(screen.queryByText(/approval_queue_pending/)).toBeNull();
});

it("offers no Approve button on inbox cards (arguments stripped), links Review to detail, and sends CSRF + reason on Deny", async () => {
  renderRoute("/approvals");
  await screen.findByRole("heading", { name: "Pending approvals (2)" });

  // No Approve control exists where arguments are not shown.
  expect(screen.queryByRole("button", { name: /Approve/i })).toBeNull();
  const review1 = screen.getByRole("link", { name: "Review #1" });
  expect(review1.getAttribute("href")).toBe("/approvals/1");
  const review2 = screen.getByRole("link", { name: "Review #2" });
  expect(review2.getAttribute("href")).toBe("/approvals/2");

  fireEvent.change(screen.getByLabelText("Reason for approval #2"), { target: { value: "too broad" } });
  fireEvent.click(screen.getByRole("button", { name: "Deny #2" }));
  await waitFor(() =>
    expect(reqs.some((r) => r.url === "/api/action/approval" && r.body?.decision === "deny")).toBe(true),
  );
  const denyReq = reqs.find((r) => r.url === "/api/action/approval" && r.body?.decision === "deny")!;
  expect(denyReq.csrf).toBe("csrf-tok-1");
  expect(denyReq.body).toEqual({ id: 2, decision: "deny", reason: "too broad" });
});

it("shows what a delete would change and what the requester says it is doing", async () => {
  const session = { session_id: "s1", task_id: 7, task_title: "Tidy the queue", doing: "Removing finished epics" };
  const display = {
    effect: { kind: "task_delete", task_id: 12, found: true, title: "Old epic", status: "open", subtasks: 2 },
    requester: { agent: "builder-1", live_sessions: 1, sessions: [session] },
  };
  const show = (over: Partial<ApprovalListRow>[]) => {
    const pending = over.map((o, i) => pendingRow(i + 1, { tool: "task_delete", ...o }));
    listResp = [200, { ...(listResp[1] as ApprovalsListResponse), pending }];
  };
  show([
    { display },
    {
      display: {
        effect: { kind: "task_delete", task_id: 9, found: false },
        requester: { live_sessions: 4, sessions: [session, { session_id: "s2" }] },
      },
    },
    { display: { effect: { error: "could not be read" }, requester: { live_sessions: 0, sessions: [] } } },
  ]);
  renderRoute("/approvals");
  await screen.findByRole("heading", { name: "Pending approvals (3)" });
  const card = (n: number) => document.getElementById(`approval-${n}`)!;
  expect(card(1).textContent).toContain("Would delete task #12 Old epic (open) and its 2 subtasks.");
  expect(card(1).textContent).toContain("its own words, not checked");
  // Another agent's words are kept apart from the page's own text.
  expect(screen.getAllByText("Removing finished epics")[0]?.tagName).toBe("BDI");
  expect(card(2).textContent).toContain("Would delete task #9: not found.");
  expect(card(2).textContent).toContain("It has 4 live sessions; which one asked is not recorded");
  expect(card(2).textContent).toContain("not said");
  expect(card(2).textContent).toContain("Showing the 2 seen last.");
  expect(card(3).textContent).toContain("What this would change could not be read.");
  expect(card(3).textContent).toContain("no live session");
  // The list still offers no Approve button.
  expect(screen.queryByRole("button", { name: /Approve/i })).toBeNull();
});

it("shows the same detail on the approval's own page", async () => {
  const [, row] = detailResp("42") as [number, ApprovalDetailResponse];
  row.tool = "task_delete";
  row.display = {
    effect: { kind: "task_delete", task_id: 12, found: true, title: "Old epic", status: "done", subtasks: 0 },
  };
  detailResp = () => [200, row];
  renderRoute("/approvals/42");
  await screen.findByRole("heading", { name: /#42/ });
  expect(document.body.textContent).toContain("Would delete task #12 Old epic (done), which has no subtasks.");
});

it("shows a '+' suffix on the pending heading when the list hits the 100-row cap", async () => {
  const capped = Array.from({ length: 100 }, (_, i) => pendingRow(i + 1));
  listResp = [
    200,
    {
      pending: capped,
      approved_unconsumed: [],
      reusable_passes: [],
      expired_passes: [],
      expired_passes_total: 0,
      expired_passes_truncated: false,
      gated_tools: ["task_add"],
      pass_ttl_hours: 4,
    },
  ];
  renderRoute("/approvals");
  expect(await screen.findByRole("heading", { name: "Pending approvals (100+)" })).toBeTruthy();
});

it("shows a second-approval card (not an error) when an approval decision parks (202)", async () => {
  actionApprovalResp = () => [202, { approval_id: 99, code: "approval_required", status: "pending" }];
  renderRoute("/approvals/42");
  expect(await screen.findByRole("heading", { name: /#42/ })).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  const card = await screen.findByRole("status", { name: "Second approval required" });
  expect(card.textContent).toContain("approval #99 is pending");
  expect(screen.getByRole("link", { name: "Open approval #99" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("resets typed reason and notices when navigating between two approval detail ids", async () => {
  actionApprovalResp = () => [202, { approval_id: 99, code: "approval_required", status: "pending" }];
  renderRoute("/approvals/42");
  expect(await screen.findByRole("heading", { name: /#42/ })).toBeTruthy();

  const reasonInput = screen.getByLabelText("Reason") as HTMLInputElement;
  fireEvent.change(reasonInput, { target: { value: "reason for 42 only" } });
  expect(reasonInput.value).toBe("reason for 42 only");

  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  const openLink = await screen.findByRole("link", { name: "Open approval #99" });

  fireEvent.click(openLink);
  expect(await screen.findByRole("heading", { name: /#99/ })).toBeTruthy();
  const nextReasonInput = screen.getByLabelText("Reason") as HTMLInputElement;
  expect(nextReasonInput.value).toBe("");
  expect(screen.queryByRole("status", { name: "Second approval required" })).toBeNull();
});

const nodeDispatch = {
  task_id: 37,
  agent: "builder-2",
  run_id: "run-37-abcd",
  node: "runner-1",
  backend: "codex",
  node_cwd: "/projects/checkout-37",
  node_timeout_s: 90,
  lease_seconds: 1800,
  prompt_source: "task",
  prompt_text: "Count π\n\n  <b>literal</b>  ",
  prompt_bytes: 28,
  prompt_sha256: "db19a606ad2ce2c81720a57359a4da9deb5c54ed29fd6364fd7abae8fac65d2f",
};

it("shows the parked node binding and exact task prompt alongside the original arguments", async () => {
  detailResp = () => [200, {
    ...pendingRow(37),
    tool: "dispatch_task",
    payload_complete: true,
    payload: { ...nodeDispatch, timeout_s: 500, workdir: "/other", extra: "raw-only" },
  }];
  renderRoute("/approvals/37");
  const preview = await screen.findByRole("region", { name: "Node dispatch" });
  for (const value of ["#37", "run-37-abcd", "builder-2", "runner-1", "codex", "/projects/checkout-37", "90 s",
    "28 bytes", nodeDispatch.prompt_sha256]) {
    expect(within(preview).getByText(value)).toBeTruthy();
  }
  expect(preview.querySelector("pre")?.textContent).toBe(nodeDispatch.prompt_text);
  expect(preview.querySelector("b")).toBeNull();
  expect(preview.textContent).not.toMatch(/builder-1|1800|500 s|\/other|raw-only/);
  expect(screen.getByText("Arguments").parentElement?.textContent).toContain("raw-only");
  expect(screen.getByRole("button", { name: "Approve" })).toBeTruthy();
  expect(reqs.map((r) => [r.method, r.url])).toEqual([["GET", "/api/approvals/37"]]);
});

it("uses the supplied prompt when the caller provided it and clears stale content on refresh", () => {
  const approval = {
    tool: "dispatch_task",
    payload_complete: true,
    payload: {
      ...nodeDispatch, prompt_source: "args", prompt: "Run tests", prompt_bytes: undefined, prompt_text: undefined,
      prompt_sha256: "3f6d6baf482b1dc0f98b22715a15ec258561d1374e251315436de3c3ad599304",
    },
  };
  const { rerender } = render(<DispatchPreview approval={approval} />);
  expect(screen.getByText("Run tests")).toBeTruthy();
  expect(screen.getByText("9 bytes")).toBeTruthy();
  rerender(<DispatchPreview approval={{ ...approval, payload_complete: false }} />);
  expect(screen.queryByText("Run tests")).toBeNull();
});

it.each([
  { tool: "dispatch_resume" },
  { payload_complete: undefined },
  { payload_omissions: ["prompt_text"] },
  { payload: null },
  { payload: { ...nodeDispatch, node: undefined } },
  { payload: { ...nodeDispatch, node_cwd: " " } },
  { payload: { ...nodeDispatch, backend: { name: "other" } } },
  { payload: { ...nodeDispatch, node_timeout_s: 0 } },
  { payload: { ...nodeDispatch, prompt_source: "args" } },
  { payload: { ...nodeDispatch, prompt_bytes: 27 } },
  { payload: { ...nodeDispatch, prompt_sha256: "short" } },
])("does not infer a preview for an unrelated or incomplete payload (%#)", (patch) => {
  const approval = { tool: "dispatch_task", payload_complete: true, payload: nodeDispatch, ...patch };
  const { container } = render(<DispatchPreview approval={approval} />);
  expect(container.firstChild).toBeNull();
});

it("warns and hides Approve when payload_complete is false on detail page", async () => {
  detailResp = (id) => [
    200,
    {
      id: Number(id),
      tool: "task_add",
      status: "pending",
      requested_by: "builder-1",
      created_at: "2026-12-20T12:00:00Z",
      payload: { title: "redacted" },
      payload_complete: false,
      payload_omissions: ["args.body", "args.secret"],
      pass: { state: "none", expires_at: null },
      approver: { may_approve: "yes", reason: "you may approve this request" },
    },
  ];
  renderRoute("/approvals/77");
  expect(await screen.findByRole("heading", { name: /#77/ })).toBeTruthy();
  const warn = screen.getByRole("alert");
  expect(warn.textContent).toContain("Arguments are incomplete");
  expect(warn.textContent).toContain("args.body, args.secret");
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  expect(screen.getByRole("button", { name: "Deny" })).toBeTruthy();
});

it("revokes a reusable pass via POST /api/action/approval-pass with CSRF header", async () => {
  renderRoute("/approvals");
  await screen.findByRole("heading", { name: "Active reusable passes (1)" });

  fireEvent.click(screen.getByRole("button", { name: "Revoke reusable pass #7" }));
  await waitFor(() => expect(reqs.some((r) => r.url === "/api/action/approval-pass")).toBe(true));
  const revokeReq = reqs.find((r) => r.url === "/api/action/approval-pass")!;
  expect(revokeReq.csrf).toBe("csrf-tok-1");
  expect(revokeReq.body).toEqual({ id: 7 });
  expect(await screen.findByText("Revoked reusable pass #7.")).toBeTruthy();
});

it("shows empty state when no pending approvals exist", async () => {
  listResp = [
    200,
    {
      pending: [],
      approved_unconsumed: [],
      reusable_passes: [],
      expired_passes: [],
      expired_passes_total: 0,
      expired_passes_truncated: false,
      gated_tools: [],
      pass_ttl_hours: 4,
    },
  ];
  renderRoute("/approvals");
  expect(await screen.findByRole("heading", { name: "Pending approvals (0)" })).toBeTruthy();
  expect(screen.getByText("Nothing is waiting for a decision.")).toBeTruthy();
});

it("renders 401 sign-in prompt and 403 refusal without showing empty state", async () => {
  listResp = [401, { error: "bearer token required" }];
  renderRoute("/approvals");
  const alert401 = await screen.findByRole("alert");
  expect(alert401.textContent).toContain("Sign in required");
  expect(screen.getByRole("link", { name: "Sign in" }).getAttribute("href")).toContain("/login?next=");
  expect(screen.queryByText("Nothing is waiting for a decision.")).toBeNull();

  cleanup();
  listResp = [403, { error: "approval_pending is not available to your profile" }];
  renderRoute("/approvals");
  const alert403 = await screen.findByRole("alert");
  expect(alert403.textContent).toContain("approval_pending is not available to your profile");
  expect(screen.queryByText("Nothing is waiting for a decision.")).toBeNull();
});

it("renders verified and stale attestation strips while withholding pending and failed values", async () => {
  // 1. Verified receipt shows snapshot value (5) while heading stays live count (2).
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-v",
              receipt_ulid: "01VERIFIED",
              semantic_model_version: "abcdef1234567890",
              as_of: "2026-12-20T12:00:00Z",
              attestation_status: "verified",
            },
          ],
        },
      ];
    }
    if (tool === "computation_get") {
      return [200, { attestation_status: "verified", rows: [{ dimensions: {}, value: 5 }] }];
    }
    return [200, emptyQueue];
  };
  renderRoute("/approvals");
  expect(await screen.findByRole("heading", { name: "Pending approvals (2)" })).toBeTruthy();
  expect(await screen.findByRole("link", { name: "Attested" })).toBeTruthy();
  expect(document.body.textContent).toContain("approval_queue_pending: 5");

  // 2. Stale receipt is dimmed and flagged.
  cleanup();
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-s",
              receipt_ulid: "01STALE",
              semantic_model_version: "abcdef1234567890",
              as_of: "2020-01-01T00:00:00Z",
              stale_after: "2020-04-01T00:00:00Z",
              warning: "definition expired",
              attestation_status: "stale",
            },
          ],
        },
      ];
    }
    if (tool === "computation_get") {
      return [200, { attestation_status: "stale", rows: [{ dimensions: {}, value: 3 }] }];
    }
    return [200, emptyQueue];
  };
  renderRoute("/approvals");
  expect(await screen.findByRole("link", { name: "Stale definition" })).toBeTruthy();
  expect(document.body.textContent).toContain("definition expired");

  // 3. Pending receipt withholds sentinel value 42424 and offers Verify now.
  cleanup();
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-p",
              receipt_ulid: "01PENDING",
              as_of: "2026-12-20T12:00:00Z",
              attestation_status: "pending",
              rows: [{ dimensions: {}, value: 42424 }],
            },
          ],
        },
      ];
    }
    return [200, emptyQueue];
  };
  renderRoute("/approvals");
  expect(await screen.findByRole("link", { name: "Unattested" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Verify now" })).toBeTruthy();
  expect(document.body.textContent).not.toContain("42424");

  // 4. Failed receipt withholds sentinel value 88888 and reports mismatch_code.
  cleanup();
  toolResp = (tool) => {
    if (tool === "computation_list") {
      return [
        200,
        {
          computations: [
            {
              computation_id: "comp-f",
              receipt_ulid: "01FAILED",
              as_of: "2026-12-20T12:00:00Z",
              attestation_status: "failed",
              mismatch_code: "tampered_receipt",
              latest_verdict_id: "verd-1",
            },
          ],
        },
      ];
    }
    return [200, emptyQueue];
  };
  renderRoute("/approvals");
  const failedAlert = await screen.findByRole("alert");
  expect(failedAlert.textContent).toContain("Attestation failed (tampered_receipt)");
  expect(failedAlert.textContent).toContain("failed figure withheld");
  expect(document.body.textContent).not.toContain("88888");
});

it("refetches approvals list and detail on SSE events, shows offline banner, and stops on auth_revoked", async () => {
  vi.useFakeTimers();
  const client = new QueryClient();
  const invalidate = vi.spyOn(client, "invalidateQueries");
  const states: string[] = [];

  const stop = connectApprovalsLive(client, (s) => states.push(s));
  const source = FakeEventSource.instances[0]!;
  expect(source.url).toBe("/api/events/stream?channel_prefix=agent.approval.");

  source.emitOpen();
  source.dispatchEvent(new Event("agent.approval.requested"));
  source.dispatchEvent(new Event("agent.approval.resolved"));
  act(() => void vi.advanceTimersByTime(2500));
  expect(invalidate).toHaveBeenCalledTimes(1);
  expect(invalidate).toHaveBeenCalledWith({ queryKey: ["approvals"] });

  source.emitOffline();
  source.dispatchEvent(new Event("agent.approval.pass_revoked"));
  source.dispatchEvent(new Event("auth_revoked"));
  act(() => void vi.advanceTimersByTime(2500));
  expect(invalidate).toHaveBeenCalledTimes(1);
  expect(states).toEqual(["live", "offline", "signed-out"]);
  expect(source.closed).toBe(true);
  stop();
});

it("shows reconnect banner and refetches detail page when SSE fires", async () => {
  renderRoute("/approvals/42");
  expect(await screen.findByRole("heading", { name: /#42/ })).toBeTruthy();
  const source = FakeEventSource.instances[0]!;
  expect(source.url).toBe("/api/events/stream?channel_prefix=agent.approval.");

  act(() => source.emitOffline());
  expect(screen.getByText("Not live. Reload to reconnect.")).toBeTruthy();
  expect(screen.getByText(/Polling for updates/)).toBeTruthy();
});

it("renders approval detail payload, profile diff, provenance, and handles actions", async () => {
  renderRoute("/approvals/42");
  expect(await screen.findByRole("heading", { name: /#42/ })).toBeTruthy();
  expect(screen.getByText("Client-asserted (unverified)")).toBeTruthy();
  expect(screen.getByText("My-IDE-Client/2.3.4 (harness: cursor) via http_header")).toBeTruthy();
  expect(screen.getByText("Change (+2 −0 lines)")).toBeTruthy();
  expect(screen.getByText(/\+ tool: task_claim/)).toBeTruthy();
  expect(screen.getByText(/"cfg-base"/)).toBeTruthy();

  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "approved on detail" } });
  fireEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(reqs.some((r) => r.url === "/api/action/approval")).toBe(true));
  const req = reqs.find((r) => r.url === "/api/action/approval")!;
  expect(req.csrf).toBe("csrf-tok-1");
  expect(req.body).toEqual({ id: 42, decision: "approve", reason: "approved on detail" });
});

it("omits revoke button on an expired pass detail page and renders unknown when provenance is absent", async () => {
  detailResp = (id) => [
    200,
    {
      id: Number(id),
      tool: "task_add",
      status: "approved",
      requested_by: "builder-1",
      created_at: "2026-12-19T10:00:00Z",
      resolved_by: "operator",
      resolved_at: "2026-12-19T10:05:00Z",
      resolved_transport: null,
      caller_provenance: null,
      payload: { title: "Past its time" },
      pass: { state: "expired", expires_at: "2026-12-19T14:05:00Z" },
    },
  ];
  renderRoute("/approvals/55");
  expect(await screen.findByRole("heading", { name: /#55/ })).toBeTruthy();
  expect(document.body.textContent).toContain("Status expired");
  expect(document.body.textContent).toContain("unknown");
  expect(document.body.textContent).not.toContain("via internal");
  expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull();
});
