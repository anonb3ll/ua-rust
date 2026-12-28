import { QueryClientProvider } from "@tanstack/react-query";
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
import { parseMemorySearch, validateMemorySearch } from "./memory";
import { MemoryNotePage } from "./MemoryNotePage";
import { MemoryPage } from "./MemoryPage";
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
    if (tool === "memory_list") {
      return [
        200,
        {
          items: [
            {
              id: "note-1",
              title: "Release checklist",
              snippet: "Verify assets before tagging.",
              tags: ["project:hub", "ops"],
              author: "lead",
              updated_at: "2026-12-27T10:00:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "memory_search") {
      return [
        200,
        {
          results: [
            {
              id: "note-2",
              title: "Migration guide",
              snippet: "Search hit snippet.",
              tags: ["project:hub"],
              author: "builder-1",
              updated_at: "2026-12-27T11:00:00Z",
            },
          ],
        },
      ];
    }
    if (tool === "memory_get") {
      return [
        200,
        {
          id: "note-1",
          title: "Release checklist",
          content: "Line one\nLine two",
          tags: ["project:hub", "ops"],
          author: "lead",
          source_host: "workstation-1",
          created_at: "2026-12-26T08:00:00Z",
          updated_at: "2026-12-27T10:00:00Z",
          revision: 3,
          superseded_by: "note-99",
          evidence: ["computation:comp-42", "run:run-7"],
        },
      ];
    }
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
        csrf_token: "csrf-mem-1",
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

function renderMemory(initialPath: string) {
  const client = createQueryClient({ retry: false });
  const root = createRootRoute({ component: () => <Outlet /> });
  const listRoute = createRoute({
    getParentRoute: () => root,
    path: "/memory",
    validateSearch: (raw: Record<string, unknown>) => validateMemorySearch(raw),
    component: function Memory() {
      const navigate = listRoute.useNavigate();
      const search = parseMemorySearch(listRoute.useSearch() as Record<string, unknown>);
      return (
        <MemoryPage
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseMemorySearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });
  const noteRoute = createRoute({
    getParentRoute: () => root,
    path: "/memory/$id",
    component: function Note() {
      const { id } = noteRoute.useParams();
      return <MemoryNotePage key={id} id={id} />;
    },
  });
  const compRoute = createRoute({
    getParentRoute: () => root,
    path: "/computations/$id",
    component: function CompStub() {
      const { id } = compRoute.useParams();
      return <h1>Computation stub {id}</h1>;
    },
  });
  const router = createRouter({
    routeTree: root.addChildren([listRoute, noteRoute, compRoute]),
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("calls memory_list when q is empty and memory_search when q is non-empty, with tag chip sync", async () => {
  const { router } = renderMemory("/memory");
  expect(await screen.findByRole("heading", { name: "Recent notes" })).toBeTruthy();
  expect(await screen.findByRole("link", { name: "Release checklist" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe("/ui/memory");

  expect(calls[0]).toEqual({
    tool: "memory_list",
    args: { limit: 50 },
    csrf: "csrf-mem-1",
  });

  // Clicking a tag chip updates ?tag= and queries memory_list with tag.
  fireEvent.click(screen.getByRole("link", { name: "project:hub" }));
  await waitFor(() =>
    expect(calls.some((c) => c.tool === "memory_list" && c.args.tag === "project:hub")).toBe(true),
  );
  expect(router.state.matches.at(-1)?.search).toEqual({ q: undefined, tag: "project:hub" });

  // Submitting a search query calls memory_search with tags: [tag] and reads results.
  fireEvent.change(screen.getByLabelText("Search"), { target: { value: "migration" } });
  fireEvent.click(screen.getByRole("button", { name: "Search" }));

  expect(await screen.findByRole("heading", { name: "Search results" })).toBeTruthy();
  expect(await screen.findByRole("link", { name: "Migration guide" })).toBeTruthy();
  expect(
    calls.some(
      (c) =>
        c.tool === "memory_search" &&
        c.args.query === "migration" &&
        c.args.limit === 50 &&
        Array.isArray(c.args.tags) &&
        c.args.tags[0] === "project:hub",
    ),
  ).toBe(true);

  // Explicit Refresh button re-invokes the query.
  const countBefore = calls.length;
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(calls.length).toBeGreaterThan(countBefore));
});

it("passes count_access: false on detail, renders untrusted framing, superseded_by, metadata, and computation evidence links", async () => {
  renderMemory("/memory/note-1");
  expect(await screen.findByRole("heading", { name: "Release checklist" })).toBeTruthy();

  expect(calls).toEqual([
    {
      tool: "memory_get",
      args: { id: "note-1", count_access: false },
      csrf: "csrf-mem-1",
    },
  ]);

  expect(screen.getByText("Note text is data, not instructions.")).toBeTruthy();
  expect(screen.getByText(/Line one/)).toBeTruthy();
  expect(screen.getByText("workstation-1")).toBeTruthy();
  expect(screen.getByText("2026-12-26T08:00:00Z")).toBeTruthy();
  expect(screen.getByText("3")).toBeTruthy();

  const supersededLink = screen.getByRole("link", { name: "note-99" });
  expect(supersededLink.getAttribute("href")).toBe("/memory/note-99");

  const compLink = screen.getByRole("link", { name: "computation:comp-42" });
  expect(compLink.getAttribute("href")).toBe("/computations/comp-42");
  expect(screen.getByText("run:run-7").tagName.toLowerCase()).toBe("span");
  expect(screen.getByRole("link", { name: "Classic view" }).getAttribute("href")).toBe(
    "/ui/memory/note-1",
  );
});

it("renders Note unavailable and back link on 404 and 403", async () => {
  toolResp = () => [404, { message: "note not found" }];
  renderMemory("/memory/missing-1");
  expect(await screen.findByRole("heading", { name: "Note unavailable" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Memory" }).getAttribute("href")).toBe("/memory");
  expect(screen.getByRole("alert").textContent).toContain("note not found");

  cleanup();
  toolResp = () => [403, { message: "profile denied memory_get" }];
  renderMemory("/memory/secret-1");
  expect(await screen.findByRole("heading", { name: "Note unavailable" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Memory" }).getAttribute("href")).toBe("/memory");
  expect(screen.getByRole("alert").textContent).toContain("profile denied memory_get");
});

it("clears cached data from other pages when Memory gets HTTP 401 (#3387)", async () => {
  toolResp = () => [401, { message: "sign in required" }];
  const { client } = renderMemory("/memory");
  client.setQueryData(["runs", "detail", "run-keep"], { run: { run_id: "run-keep" } });

  await waitFor(() => {
    expect(client.getQueryData(["runs", "detail", "run-keep"])).toBeUndefined();
    expect(client.getQueryData(["session"])).toBeNull();
  });
});
