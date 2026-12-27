import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { OAuthSession } from "./oauth";
import { OAuthPage } from "./OAuthPage";

const session = (id: string, over: Partial<OAuthSession> = {}): OAuthSession => ({
  session_id: id,
  client_id: `client-${id}`,
  client_name: `Claude Code (${id})`,
  identity: "remote-agent",
  approved_by: "operator",
  grant_type: "authorization_code",
  scope: "mcp",
  resource: "https://hub.example/mcp",
  created_at: "2026-01-01T00:00:00Z",
  live_until: "2027-01-01T00:00:00Z",
  last_used_at: "2026-01-02T00:00:00Z",
  ...over,
});

let sessions: OAuthSession[];
let oauthEnabled: boolean;
let calls: { tool: string; args: Record<string, unknown>; csrf: string | undefined }[];
let answer: (tool: string, args: Record<string, unknown>) => [number, unknown];

beforeEach(() => {
  sessions = [
    session("fam-1", { client_name: "Claude Code", identity: "agent-a", scope: "mcp" }),
    session("fam-2", { client_name: "Codex", identity: "agent-b", scope: "mcp", last_used_at: null }),
  ];
  oauthEnabled = true;
  calls = [];
  answer = (tool, args) => {
    if (tool === "oauth_device_manage" && args.action === "list") {
      return [200, { oauth_enabled: oauthEnabled, session_count: sessions.length, sessions }];
    }
    if (tool === "oauth_device_manage" && args.action === "revoke") {
      const id = String(args.session_id);
      const before = sessions.length;
      sessions = sessions.filter((s) => s.session_id !== id);
      const revoked = before - sessions.length;
      return [200, { ok: true, revoked_sessions: revoked, revoked_tokens: revoked * 2, session_ids: revoked ? [id] : [] }];
    }
    return [404, { message: "unexpected tool" }];
  };
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-1" });
    const tool = url.replace("/api/tools/", "");
    const args = JSON.parse(String(init?.body));
    calls.push({ tool, args, csrf: (init?.headers as Record<string, string>)["x-csrf-token"] });
    const [status, body] = answer(tool, args);
    return Response.json(body, { status });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function open() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const signIns = createRoute({ getParentRoute: () => root, path: "/sign-ins", component: OAuthPage });
  const approval = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: function StubApproval() {
      const { id } = approval.useParams();
      return <p data-testid="approval-target">Approval #{id}</p>;
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([signIns, approval]),
    basepath: "/ui/app",
    history: createMemoryHistory({ initialEntries: ["/ui/app/sign-ins"] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router };
}

it("lists active OAuth sign-ins with client, agent, scope and last use", async () => {
  open();
  expect(await screen.findByText("Claude Code")).toBeTruthy();
  expect(screen.getByText("agent-a")).toBeTruthy();
  expect(screen.getByText("Codex")).toBeTruthy();
  expect(screen.getByText("agent-b")).toBeTruthy();
  expect(screen.getAllByText("mcp")).toHaveLength(2);
  expect(screen.getByText("Never")).toBeTruthy();
  expect(calls[0]).toEqual({ tool: "oauth_device_manage", args: { action: "list" }, csrf: "csrf-1" });
});

it("revokes one OAuth sign-in at a time with CSRF and refreshes the list", async () => {
  open();
  const btn = await screen.findByRole("button", { name: "Revoke Claude Code for agent-a" });
  fireEvent.click(btn);

  await waitFor(() => expect(screen.queryByText("Claude Code")).toBeNull());
  expect(screen.getByText("Codex")).toBeTruthy();
  expect(screen.getByRole("status").textContent).toContain("Revoked Claude Code (agent-a).");
  expect(calls.some((c) => c.tool === "oauth_device_manage" && c.args.action === "revoke" && c.args.session_id === "fam-1" && c.csrf === "csrf-1")).toBe(true);
});

it("shows a refusal instead of an empty list", async () => {
  answer = () => [403, { message: "oauth_device_manage is not in this profile" }];
  open();
  expect((await screen.findByRole("alert")).textContent).toContain("oauth_device_manage is not in this profile");
  expect(screen.queryByText("No active OAuth sign-ins.")).toBeNull();
});

it("links to the Inbox via SPA route when a revoke parks for approval", async () => {
  answer = (tool, args) => {
    if (tool === "oauth_device_manage" && args.action === "list") {
      return [200, { oauth_enabled: true, session_count: sessions.length, sessions }];
    }
    return [202, { approval_id: 42 }];
  };
  const { router } = open();
  fireEvent.click(await screen.findByRole("button", { name: "Revoke Claude Code for agent-a" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("#42");
  const link = screen.getByRole("link", { name: "Open the approval" });
  expect(link.getAttribute("href")).toBe("/ui/app/approvals/42");
  fireEvent.click(link);
  expect((await screen.findByTestId("approval-target")).textContent).toBe("Approval #42");
  expect(router.state.location.pathname).toBe("/approvals/42");
});

it("reports when OAuth is disabled", async () => {
  sessions = [];
  oauthEnabled = false;
  open();
  expect(await screen.findByText("OAuth is not enabled on this hub.")).toBeTruthy();
});
