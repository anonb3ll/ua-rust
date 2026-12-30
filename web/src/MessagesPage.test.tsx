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
  MESSAGES_READONLY_BANNER,
  type MessagesSearch,
  parseMessagesSearch,
  validateMessagesSearch,
} from "./coord";
import { MessagesPage } from "./MessagesPage";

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
    if (tool === "message_list") {
      return [
        200,
        {
          unread: 1,
          messages: [
            {
              seq: 10,
              created_at: "2026-06-01T09:00:00Z",
              from_agent: "lead-1",
              to_agent: "builder-1",
              to_session: "",
              act: "inform",
              body: "Older message line 1\nMore details",
              read_at: "2026-06-01T09:05:00Z",
              task_id: null,
              trust: { level: "verified" },
            },
            {
              seq: 11,
              created_at: "2026-06-01T10:00:00Z",
              from_agent: "builder-2",
              to_agent: "builder-1",
              to_session: "sess-9",
              act: "request",
              body: "<script>alert(1)</script><img src=x onerror=alert(2)> review task\nFull body line 2",
              read_at: null,
              task_id: 42,
              trust: { level: "untrusted" },
            },
          ],
        },
      ];
    }
    return [404, { message: "unexpected tool" }];
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({ identity: "operator", auth: "cookie", csrf_token: "csrf-msg-1" });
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

function openMessages(initialPath: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <Outlet /> });
  const messages = createRoute({
    getParentRoute: () => root,
    path: "/messages",
    validateSearch: (raw: Record<string, unknown>): MessagesSearch => validateMessagesSearch(raw),
    component: function MessagesStub() {
      const navigate = messages.useNavigate();
      const search = parseMessagesSearch(messages.useSearch() as Record<string, unknown>);
      return (
        <MessagesPage
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseMessagesSearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });
  const work = createRoute({ getParentRoute: () => root, path: "/work", component: () => <p>Work</p> });
  const router = createRouter({
    routeTree: root.addChildren([messages, work]),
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

it("preserves the verbatim read-only banner, reverses rows newest-first, escapes HTML bodies, and links tasks", async () => {
  openMessages("/ui/app/messages");

  expect(await screen.findByText(MESSAGES_READONLY_BANNER)).toBeTruthy();
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/messages");

  const items = await screen.findAllByRole("listitem");
  expect(items).toHaveLength(2);
  // Newest-first: seq 11 appears before seq 10.
  expect(items[0]?.textContent).toContain("seq 11");
  expect(items[0]?.textContent).toContain("unread");
  expect(items[0]?.textContent).toContain("builder-1 (session sess-9)");
  expect(items[0]?.textContent).toContain("Trust: untrusted");
  expect(items[1]?.textContent).toContain("seq 10");
  expect(items[1]?.textContent).toContain("Trust: verified");

  // HTML inside message body is escaped as plain text; no script/img nodes are created.
  expect(document.querySelector("script")).toBeNull();
  expect(document.querySelector("img")).toBeNull();
  expect(items[0]?.querySelector("pre")?.textContent).toContain(
    "<script>alert(1)</script><img src=x onerror=alert(2)>",
  );

  // Task cross-link points to React Work drawer.
  expect(within(items[0]!).getByRole("link", { name: "#42" }).getAttribute("href")).toBe(
    "/ui/app/work?task=42",
  );

  expect(calls[0]).toEqual({
    url: "/api/tools/message_list",
    method: "POST",
    tool: "message_list",
    args: { limit: 200 },
    csrf: "csrf-msg-1",
  });
});

it("forwards to_agent and unread_only from URL and filter form to message_list", async () => {
  const { router } = openMessages("/ui/app/messages?agent=builder-1&unread=1");

  await screen.findByText(/seq 11/);
  expect(calls[0]?.args).toEqual({
    limit: 200,
    to_agent: "builder-1",
    unread_only: true,
  });
  expect(router.state.matches.at(-1)?.search).toEqual({ agent: "builder-1", unread: true });

  const form = screen.getByRole("form", { name: "Filter messages" });
  fireEvent.change(within(form).getByLabelText("Mailbox (agent label)"), {
    target: { value: "reviewer-1" },
  });
  fireEvent.click(within(form).getByLabelText("Unread only"));
  fireEvent.submit(form);

  await waitFor(() =>
    expect(
      calls.some(
        (c) =>
          c.tool === "message_list" &&
          c.args.to_agent === "reviewer-1" &&
          c.args.unread_only === undefined,
      ),
    ).toBe(true),
  );
});

it("renders an inline alert on 403 refusal from message_list", async () => {
  answer = () => [403, { message: "message_list is not in this profile" }];
  openMessages("/ui/app/messages");

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("message_list is not in this profile");
  expect(screen.queryByText("No messages.")).toBeNull();
});

it("renders hub, person, and agent sender_kind badges and omits badge for legacy null rows", async () => {
  answer = (tool) => {
    if (tool === "message_list") {
      return [
        200,
        {
          unread: 0,
          messages: [
            {
              seq: 1,
              created_at: "2026-06-01T09:00:00Z",
              from_agent: "legacy-sender",
              sender_kind: null,
              to_agent: "builder-1",
              act: "inform",
              body: "Legacy row",
              read_at: "2026-06-01T09:01:00Z",
            },
            {
              seq: 2,
              created_at: "2026-06-01T09:02:00Z",
              from_agent: "builder-2",
              sender_kind: "agent",
              to_agent: "builder-1",
              act: "inform",
              body: "Agent row",
              read_at: "2026-06-01T09:03:00Z",
            },
            {
              seq: 3,
              created_at: "2026-06-01T09:04:00Z",
              from_agent: "hub-node",
              sender_kind: "person",
              to_agent: "builder-1",
              act: "inform",
              body: "Person named hub-node",
              read_at: "2026-06-01T09:05:00Z",
            },
            {
              seq: 4,
              created_at: "2026-06-01T09:06:00Z",
              from_agent: "hub-questions",
              sender_kind: "hub",
              to_agent: "builder-1",
              act: "inform",
              body: "Hub service row",
              read_at: "2026-06-01T09:07:00Z",
            },
          ],
        },
      ];
    }
    return [404, { message: "unexpected tool" }];
  };

  openMessages("/ui/app/messages");
  const items = await screen.findAllByRole("listitem");
  expect(items).toHaveLength(4);
  // Newest-first: seq 4 (hub), seq 3 (person), seq 2 (agent), seq 1 (legacy null).
  expect(items[0]?.querySelector("[data-sender-kind='hub']")?.textContent).toBe("hub");
  expect(items[1]?.querySelector("[data-sender-kind='person']")?.textContent).toBe("person");
  expect(items[2]?.querySelector("[data-sender-kind='agent']")?.textContent).toBe("agent");
  expect(items[3]?.querySelector("[data-sender-kind]")).toBeNull();
});
