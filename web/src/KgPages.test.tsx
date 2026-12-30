import { focusManager, QueryClientProvider } from "@tanstack/react-query";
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
import { clearSignedOutCache } from "./authCache";
import {
  KG_COMMUNITY_UNTRUSTED_BANNER,
  KG_ENTITY_UNTRUSTED_BANNER,
  KG_GRAPH_KHOP_UNTRUSTED_BANNER,
  KG_GRAPH_PATH_UNTRUSTED_BANNER,
  KG_REVIEW_UNTRUSTED_BANNER,
  KG_SEARCH_UNTRUSTED_BANNER,
  kgNodeKeys,
  kgReviewReasonsKey,
  MAX_ENTITY_EPISODE_LOOKUPS,
  MAX_REVIEW_NODE_LOOKUPS,
  parseKgEntitySearch,
  parseKgGraphSearch,
  parseKgIndexSearch,
  validateKgEntitySearch,
  validateKgGraphSearch,
  validateKgIndexSearch,
} from "./kg";
import { KgEntityPage } from "./KgEntityPage";
import { KgGraphPage } from "./KgGraphPage";
import { KgIndexPage } from "./KgIndexPage";
import { KgReviewPage } from "./KgReviewPage";
import { createQueryClient } from "./router";

interface RecordedCall {
  tool: string;
  args: Record<string, unknown>;
  csrf: string | null;
}

let calls: RecordedCall[];
let handlers: Record<string, (args: Record<string, unknown>) => [number, unknown]>;

beforeEach(() => {
  calls = [];
  handlers = {
    kg_ontology_get: () => [
      200,
      {
        classes: [
          {
            name: "Service",
            parent: "Thing",
            description: "Deployed service",
            state: "published",
            revision: 1,
          },
          {
            name: "DraftCluster",
            parent: "Service",
            description: "Draft cluster class",
            state: "draft",
            revision: 1,
          },
        ],
        predicates: [
          {
            name: "depends_on_service",
            domain: "Service",
            range_class: "Service",
            cardinality: "many",
            description: "Runtime dependency",
            state: "published",
            revision: 1,
          },
          {
            name: "draft_rel",
            domain: "Service",
            range_datatype: "string",
            cardinality: "single",
            description: "Draft predicate",
            state: "draft",
            revision: 2,
          },
        ],
      },
    ],
    kg_review_queue: () => [
      200,
      {
        proposed_facts: [
          {
            id: "fact-1",
            kind: "entity_fact",
            subject_id: "ent-api",
            predicate: "depends_on_service",
            object_id: "ent-db",
            confidence: 0.88,
            world_from: "2026-01-01T00:00:00Z",
            world_to: "",
            asserted_by: "builder-1",
            sources: [
              {
                episode_id: "ep-mem-1",
                extractor: "structural",
                extractor_version: "1",
                confidence: 0.9,
                span: { line: 4, api_key: "secret-leak-test" },
              },
            ],
          },
        ],
        proposed_merges: [
          {
            edge_id: "merge-1",
            src_id: "ent-api",
            src_label: "Billing API",
            dst_id: "ent-api-dup",
            dst_label: "Billing Service",
            score: 0.9412,
            asserted_by: "extractor-1",
            valid_from: "2026-12-27T10:00:00Z",
            details: { reason: "alias_match", token: "should-be-redacted" },
          },
        ],
        proposed_contradictions: [
          {
            edge_id: "contra-1",
            src_id: "ent-api",
            src_external_id: "Service:ent-api",
            dst_id: "ent-db",
            dst_external_id: "Service:ent-db",
            asserted_by: "builder-2",
            valid_from: "2026-12-27T11:00:00Z",
            details: { conflict: "owner", password: "secret-password" },
          },
        ],
      },
    ],
    kg_search: () => [
      200,
      {
        mode: "global",
        total_candidates: 2,
        legs: {
          lexical_entities: 1,
          lexical_facts: 1,
          semantic_candidates: 0,
          graph_candidates: 1,
          community_leg: "included",
        },
        results: [
          {
            entity: {
              id: "ent-api",
              external_id: "Service:ent-api",
              label: "Billing API",
              class: "Service",
              visibility: "org",
              aliases: [{ name: "billing-svc" }, { name: "<script>alert(1)</script>" }],
            },
            score: 0.9123,
            legs: ["lexical", "graph"],
            facts: [
              {
                predicate: "depends_on_service",
                direction: "out",
                counterparty_id: "ent-db",
                counterparty_label: "Postgres Primary",
                confidence: 0.95,
                world_from: "2026-01-01T00:00:00Z",
                world_to: "",
              },
            ],
            explain: {
              seed_label: "Billing",
              hops: 1,
              path: [
                {
                  direction: "out",
                  subject_id: "ent-api",
                  subject_label: "Billing API",
                  predicate: "depends_on_service",
                  object_id: "ent-db",
                  object_label: "Postgres Primary",
                  state: "active",
                  confidence: 0.95,
                  world_from: "2026-01-01T00:00:00Z",
                  world_to: "",
                  evidence: [
                    {
                      episode_id: "ep-mem-1",
                      extractor: "structural",
                      extractor_version: "1",
                      confidence: 0.95,
                    },
                  ],
                },
              ],
            },
          },
        ],
        communities: [
          {
            external_id: "comm-payments",
            member_count: 5,
            fact_count: 12,
            summary: "Payments services rely on Postgres Primary.",
          },
        ],
      },
    ],
    kg_entity_get: () => [
      200,
      {
        entity: {
          id: "ent-api",
          external_id: "Service:ent-api",
          label: "Billing API",
          class: "Service",
          visibility: "org",
          team_id: "core",
          asserted_by: "operator",
          asserted_by_kind: "human",
          created_at: "2026-12-01T00:00:00Z",
          aliases: [{ name: "billing-svc" }],
          keys: [{ name: "svc:billing-api" }],
        },
        class_ancestry: ["Thing", "Service"],
        resolved_from: "ent-api-old",
      },
    ],
    kg_entity_timeline: () => [
      200,
      {
        truncated: true,
        timeline: [
          {
            direction: "out",
            counterparty_label: "Postgres Primary",
            counterparty_external_id: "Service:ent-db",
            fact: {
              predicate: "depends_on_service",
              object_id: "ent-db",
              subject_id: "ent-api",
              state: "active",
              confidence: 0.95,
              world_from: "2026-01-01T00:00:00Z",
              world_to: "",
              valid_from: "2026-12-01T00:00:00Z",
              valid_to: "",
              asserted_by: "operator",
              sources: [
                {
                  episode_id: "ep-mem-1",
                  extractor: "structural",
                  extractor_version: "1",
                  confidence: 0.95,
                  span: { line: 1 },
                },
              ],
            },
          },
          {
            direction: "out",
            fact: {
              predicate: "homepage",
              value: "https://example.com/billing",
              state: "proposed",
              confidence: 0.7,
              world_from: "",
              world_to: "",
              valid_from: "2026-12-02T00:00:00Z",
              valid_to: "",
              asserted_by: "builder-1",
              sources: [],
            },
          },
        ],
      },
    ],
    graph_neighbors: () => [
      200,
      {
        truncated: true,
        neighbors: [
          {
            direction: "out",
            edge: { kind: "fact", state: "active", weight: 0.95 },
            node: {
              id: "ent-db",
              kind: "entity",
              external_id: "Service:ent-db",
              display_label: "Postgres Primary",
              visibility: "org",
            },
          },
          {
            direction: "in",
            edge: { kind: "mentions", state: "active", weight: 1.0 },
            node: {
              id: "node-task-7",
              kind: "task",
              external_id: "7",
              display_label: "Migrate billing",
              visibility: "org",
            },
          },
        ],
      },
    ],
    graph_node_get: (args) => {
      const id = String(args.node_id ?? "");
      if (id === "ep-mem-1") {
        return [
          200,
          {
            node: {
              id,
              kind: "episode",
              external_id: "memory_note:note-42:abcdef",
              display_label: "Billing architecture",
            },
          },
        ];
      }
      if (id === "ent-api") {
        return [200, { node: { id, kind: "entity", display_label: "Billing API" } }];
      }
      if (id === "ent-db") {
        return [200, { node: { id, kind: "entity", display_label: "Postgres Primary" } }];
      }
      return [404, { message: "not found" }];
    },
    kg_path: () => [
      200,
      {
        found: true,
        from: { id: "ent-api", label: "Billing API" },
        to: { id: "ent-db", label: "Postgres Primary" },
        hops: 1,
        truncated: false,
        path: [
          {
            direction: "out",
            subject_id: "ent-api",
            subject_label: "Billing API",
            predicate: "depends_on_service",
            object_id: "ent-db",
            object_label: "Postgres Primary",
            state: "active",
            confidence: 0.95,
            world_from: "2026-01-01T00:00:00Z",
            world_to: "",
            evidence: [{ episode_id: "ep-mem-1", extractor: "structural" }],
          },
        ],
      },
    ],
    graph_traverse: () => [
      200,
      {
        hops_completed: 2,
        visited_edges: 10,
        truncated: true,
        truncation_reason: "max_nodes",
        nodes: [
          {
            id: "ent-api",
            kind: "entity",
            external_id: "Service:ent-api",
            display_label: "Billing API",
            visibility: "org",
          },
          {
            id: "node-mem-1",
            kind: "memory_note",
            external_id: "note-42",
            display_label: "Architecture Note",
            visibility: "org",
          },
        ],
        edges: [
          {
            src_id: "ent-api",
            dst_id: "node-mem-1",
            kind: "derived_from",
            state: "active",
            weight: 0.9,
          },
        ],
      },
    ],
    kg_fact_review: () => [200, { ok: true }],
    kg_entity_merge: () => [200, { ok: true }],
    kg_ontology_publish: () => [200, { ok: true }],
  };

  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") {
      return Response.json({
        identity: "operator",
        kind: "human",
        verified: true,
        auth: "cookie",
        csrf_token: "csrf-kg-tok",
      });
    }
    if (url.startsWith("/api/tools/")) {
      const tool = decodeURIComponent(url.replace("/api/tools/", ""));
      const args = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      const headers = new Headers(init?.headers);
      calls.push({ tool, args, csrf: headers.get("x-csrf-token") });
      const handler = handlers[tool];
      if (!handler) return Response.json({ message: `unexpected tool ${tool}` }, { status: 404 });
      const [status, body] = handler(args);
      return Response.json(body, { status });
    }
    return Response.json({ message: "not found" }, { status: 404 });
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function renderKg(initialPath: string) {
  const client = createQueryClient({ retry: false });
  const root = createRootRoute({ component: () => <Outlet /> });

  const kgRoute = createRoute({
    getParentRoute: () => root,
    path: "/kg",
    validateSearch: (raw: Record<string, unknown>) => validateKgIndexSearch(raw),
    component: function KgIndex() {
      const navigate = kgRoute.useNavigate();
      const search = parseKgIndexSearch(kgRoute.useSearch() as Record<string, unknown>);
      return (
        <KgIndexPage
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseKgIndexSearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });

  const entityRoute = createRoute({
    getParentRoute: () => root,
    path: "/kg/entities/$id",
    validateSearch: (raw: Record<string, unknown>) => validateKgEntitySearch(raw),
    component: function KgEntity() {
      const { id } = entityRoute.useParams();
      const navigate = entityRoute.useNavigate();
      const search = parseKgEntitySearch(entityRoute.useSearch() as Record<string, unknown>);
      return (
        <KgEntityPage
          key={id}
          id={id}
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseKgEntitySearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });

  const reviewRoute = createRoute({
    getParentRoute: () => root,
    path: "/kg/review",
    component: KgReviewPage,
  });

  const graphRoute = createRoute({
    getParentRoute: () => root,
    path: "/kg/graph",
    validateSearch: (raw: Record<string, unknown>) => validateKgGraphSearch(raw),
    component: function KgGraph() {
      const navigate = graphRoute.useNavigate();
      const search = parseKgGraphSearch(graphRoute.useSearch() as Record<string, unknown>);
      return (
        <KgGraphPage
          search={search}
          onSearch={(next) =>
            void navigate({
              search: parseKgGraphSearch(next as unknown as Record<string, unknown>),
            })
          }
        />
      );
    },
  });

  const workRoute = createRoute({ getParentRoute: () => root, path: "/work", component: () => <div>Work</div> });
  const memoryRoute = createRoute({
    getParentRoute: () => root,
    path: "/memory/$id",
    component: () => <div>Memory</div>,
  });
  const planRoute = createRoute({
    getParentRoute: () => root,
    path: "/plans/$id",
    component: () => <div>Plan</div>,
  });
  const runRoute = createRoute({
    getParentRoute: () => root,
    path: "/runs/$id",
    component: () => <div>Run</div>,
  });
  const approvalRoute = createRoute({
    getParentRoute: () => root,
    path: "/approvals/$id",
    component: () => <div>Approval</div>,
  });

  const router = createRouter({
    routeTree: root.addChildren([
      kgRoute,
      entityRoute,
      reviewRoute,
      graphRoute,
      workRoute,
      memoryRoute,
      planRoute,
      runRoute,
      approvalRoute,
    ]),
    history: createMemoryHistory({ initialEntries: [initialPath] }),
  });

  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { client, router };
}

it("renders /kg overview with independent panel refusals and verbatim untrusted framing", async () => {
  // 1. Happy overview: review counts + ontology classes/predicates.
  renderKg("/kg");
  expect(await screen.findByText(KG_SEARCH_UNTRUSTED_BANNER)).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(await screen.findByText("1 proposed facts")).toBeTruthy();
  expect(screen.getByText("1 proposed merges")).toBeTruthy();
  expect(screen.getByText("1 contradictions")).toBeTruthy();
  expect(screen.getByText("2 ontology drafts")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Service" }).getAttribute("href")).toBe(
    "/kg?q=Service&class=Service",
  );
  expect(screen.getByText("depends_on_service")).toBeTruthy();

  // 2. Refusal on kg_review_queue still renders Classes and Predicates.
  cleanup();
  handlers.kg_review_queue = () => [403, { message: "profile denied kg_review_queue" }];
  renderKg("/kg");
  expect(await screen.findByText("review queue unavailable")).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("profile denied kg_review_queue");
  expect(screen.getByText("depends_on_service")).toBeTruthy();

  // 3. Refusal on kg_ontology_get still renders Review summary.
  cleanup();
  handlers.kg_review_queue = () => [
    200,
    { proposed_facts: [], proposed_merges: [], proposed_contradictions: [] },
  ];
  handlers.kg_ontology_get = () => [403, { message: "profile denied kg_ontology_get" }];
  renderKg("/kg");
  expect(await screen.findByText("0 proposed facts")).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("profile denied kg_ontology_get");
});

it("runs kg_search with explain, caps episode lookups at 32, escapes XSS, and frames communities", async () => {
  // Generate 40 distinct episode IDs in explain evidence to verify cap of 32.
  const manyEvidence = Array.from({ length: 40 }, (_, i) => ({
    episode_id: i === 0 ? "ep-mem-1" : `ep-extra-${i}`,
    extractor: "structural",
  }));
  const baseSearch = handlers.kg_search!;
  handlers.kg_search = (args) => {
    const [status, body] = baseSearch(args);
    const data = body as {
      results: Array<{ explain: { path: Array<{ evidence: unknown[] }> } }>;
    };
    data.results[0]!.explain.path[0]!.evidence = manyEvidence;
    return [status, data];
  };

  renderKg("/kg?q=Billing&mode=global&explain=1&class=Service&predicate=depends_on_service");

  expect((await screen.findAllByText("Billing API")).length).toBeGreaterThan(0);
  expect(screen.getByText(KG_SEARCH_UNTRUSTED_BANNER)).toBeTruthy();
  expect(screen.getByText(KG_COMMUNITY_UNTRUSTED_BANNER)).toBeTruthy();
  expect(screen.getByText("Payments services rely on Postgres Primary.")).toBeTruthy();
  expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeTruthy();
  expect(document.querySelectorAll("script")).toHaveLength(0);

  // Resolved memory episode link points directly to React /memory/$id route.
  expect(screen.getByRole("link", { name: "memory:note-42" }).getAttribute("href")).toBe(
    "/memory/note-42",
  );

  // Episode fan-out strictly capped at 32.
  const nodeLookups = calls.filter((c) => c.tool === "graph_node_get");
  expect(nodeLookups).toHaveLength(MAX_ENTITY_EPISODE_LOOKUPS);

  const searchCall = calls.find((c) => c.tool === "kg_search")!;
  expect(searchCall.args).toMatchObject({
    query: "Billing",
    mode: "global",
    explain: true,
    classes: ["Service"],
    predicates: ["depends_on_service"],
    max_results: 25,
  });
});

it("renders /kg/entities/$id with resolved_from, grouped facts, timeline, React cross-links, and 404 state", async () => {
  renderKg("/kg/entities/ent-api-old");

  expect(await screen.findByRole("heading", { name: /Billing API/ })).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(screen.getByText(KG_ENTITY_UNTRUSTED_BANNER)).toBeTruthy();
  expect(screen.getByText(/Merged entity/)).toBeTruthy();
  expect(screen.getByText("ent-api-old")).toBeTruthy();
  expect(screen.getByText(/Showing the first 200 facts/)).toBeTruthy();
  expect(screen.getByText(/Showing first 50 neighbours/)).toBeTruthy();

  // Evidence episode resolved to React /memory/note-42 and neighbour task to /work?task=7.
  expect(screen.getByRole("link", { name: "memory:note-42" }).getAttribute("href")).toBe(
    "/memory/note-42",
  );
  expect(screen.getByRole("link", { name: "Migrate billing" }).getAttribute("href")).toBe(
    "/work?task=7",
  );
  expect(screen.getAllByText("https://example.com/billing").length).toBe(2);

  // 404 entity renders Entity unavailable + back link.
  cleanup();
  handlers.kg_entity_get = () => [404, { message: "entity not found" }];
  renderKg("/kg/entities/missing-ent");
  expect(await screen.findByRole("heading", { name: "Entity unavailable" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "← Knowledge" }).getAttribute("href")).toBe("/kg");
});

it("renders /kg/review with zero mutations on mount, caps lookups, redacts secrets, and handles click-only mutations, 202, and 403", async () => {
  renderKg("/kg/review");

  expect(await screen.findByText(KG_REVIEW_UNTRUSTED_BANNER)).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(await screen.findByText("fact-1")).toBeTruthy();
  // Secret keys inside span and details must be redacted.
  expect(document.body.textContent).toContain("[redacted]");
  expect(document.body.textContent).not.toContain("secret-leak-test");
  expect(document.body.textContent).not.toContain("should-be-redacted");
  expect(document.body.textContent).not.toContain("secret-password");

  // ZERO mutations executed on mount.
  expect(
    calls.some((c) =>
      ["kg_fact_review", "kg_entity_merge", "kg_ontology_publish"].includes(c.tool),
    ),
  ).toBe(false);

  // 1. Accept proposed fact on explicit click.
  const factCard = document.getElementById("fact-fact-1")!;
  fireEvent.change(within(factCard).getByLabelText("Reason"), {
    target: { value: "verified in docs" },
  });
  fireEvent.click(within(factCard).getByRole("button", { name: "Accept" }));
  expect(await screen.findByText("Fact accepted.")).toBeTruthy();
  expect(calls.find((c) => c.tool === "kg_fact_review")).toEqual({
    tool: "kg_fact_review",
    args: { fact_id: "fact-1", decision: "accept", reason: "verified in docs" },
    csrf: "csrf-kg-tok",
  });

  // 2. Merge into dst (second direction) returns 202 ApprovalPending -> banner linking /approvals/901.
  handlers.kg_entity_merge = () => [202, { approval_id: 901, status: "pending" }];
  const mergeCard = document.getElementById("merge-merge-1")!;
  fireEvent.click(within(mergeCard).getByRole("button", { name: "Merge into Billing Service" }));
  const banner = await screen.findByRole("status", { name: "Approval required" });
  expect(banner.textContent).toContain("approval #901 is pending");
  expect(screen.getByRole("link", { name: "Open approval #901" }).getAttribute("href")).toBe(
    "/approvals/901",
  );
  expect(calls.find((c) => c.tool === "kg_entity_merge")).toEqual({
    tool: "kg_entity_merge",
    args: { survivor: "ent-api-dup", merged: "ent-api" },
    csrf: "csrf-kg-tok",
  });

  // 3. Publish draft class returns 403 -> inline alert without dropping session/page.
  handlers.kg_ontology_publish = () => [403, { message: "reviewer cannot publish ontology" }];
  const draftRow = document.getElementById("draft-class-DraftCluster")!;
  fireEvent.click(within(draftRow).getByRole("button", { name: "Publish class" }));
  expect(await screen.findByText("reviewer cannot publish ontology")).toBeTruthy();
  expect(calls.find((c) => c.tool === "kg_ontology_publish")).toEqual({
    tool: "kg_ontology_publish",
    args: { kind: "class", name: "DraftCluster" },
    csrf: "csrf-kg-tok",
  });

  // 4. Verify review fact node lookup cap (64) when many proposed facts exist.
  cleanup();
  calls = [];
  handlers.kg_review_queue = () => [
    200,
    {
      proposed_facts: Array.from({ length: 40 }, (_, i) => ({
        id: `pf-${i}`,
        kind: "entity_fact",
        subject_id: `sub-${i}`,
        predicate: "owns",
        object_id: `obj-${i}`,
        confidence: 0.8,
        asserted_by: "builder-1",
        sources: [],
      })),
      proposed_merges: [],
      proposed_contradictions: [],
    },
  ];
  renderKg("/kg/review");
  await waitFor(() => expect(screen.getByText("40")).toBeTruthy());
  expect(calls.filter((c) => c.tool === "graph_node_get")).toHaveLength(MAX_REVIEW_NODE_LOOKUPS);
});

it("renders /kg/graph path and k_hop modes with pure-React SVG, truncation, and no-path states", async () => {
  // 1. Path mode with SVG and hop table.
  renderKg("/kg/graph?mode=path&from=ent-api&to=ent-db");
  expect(await screen.findByText(KG_GRAPH_PATH_UNTRUSTED_BANNER)).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Classic view" })).toBeNull();
  expect(await screen.findByRole("img", { name: "Bounded path graph" })).toBeTruthy();
  expect(screen.getByText("1 hops")).toBeTruthy();
  expect(screen.getByRole("link", { name: "memory:note-42" }).getAttribute("href")).toBe(
    "/memory/note-42",
  );

  // 2. No-path state.
  cleanup();
  handlers.kg_path = () => [
    200,
    {
      found: false,
      from: { id: "ent-api", label: "Billing API" },
      to: { id: "ent-db", label: "Postgres Primary" },
      hops: 0,
      truncated: false,
      path: [],
    },
  ];
  renderKg("/kg/graph?mode=path&from=ent-api&to=ent-db");
  expect(await screen.findByText("no path")).toBeTruthy();
  expect(screen.getByText("No visible path within the hop bound.")).toBeTruthy();

  // 3. k_hop mode with SVG, truncation badge, and React cross-links.
  cleanup();
  renderKg("/kg/graph?mode=khop&seed=ent-api");
  expect(await screen.findByText(KG_GRAPH_KHOP_UNTRUSTED_BANNER)).toBeTruthy();
  expect(await screen.findByRole("img", { name: "Bounded k-hop graph" })).toBeTruthy();
  expect(screen.getByText("truncated: max_nodes")).toBeTruthy();
  expect(screen.getByText("Visited edges: 10.")).toBeTruthy();
  expect(screen.getAllByRole("link", { name: "Architecture Note" })[0]!.getAttribute("href")).toBe(
    "/memory/note-42",
  );
});

it("does not refetch Knowledge queries on window focus past staleTime", async () => {
  let now = Date.now();
  vi.spyOn(Date, "now").mockImplementation(() => now);

  const routes = [
    { path: "/kg", readyText: "1 proposed facts" },
    { path: "/kg?q=Billing&explain=1", readyText: "Billing API" },
    { path: "/kg/entities/ent-api", readyText: "Billing API" },
    { path: "/kg/review", readyText: "fact-1" },
    { path: "/kg/graph?mode=path&from=ent-api&to=ent-db", readyText: "1 hops" },
    { path: "/kg/graph?mode=khop&seed=ent-api", readyText: "Visited edges: 10." },
  ];

  for (const { path, readyText } of routes) {
    cleanup();
    calls = [];
    renderKg(path);
    expect((await screen.findAllByText(readyText)).length).toBeGreaterThan(0);

    const callsAfterLoad = calls.length;
    expect(callsAfterLoad).toBeGreaterThan(0);

    // Advance past the default 30s staleTime and simulate window focus.
    now += 60_000;
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
      window.dispatchEvent(new Event("focus"));
    });

    // Flush microtasks/timers briefly and confirm zero new KG tool calls fired.
    await new Promise((r) => setTimeout(r, 25));
    expect(calls.length, `expected no window-focus refetch for ${path}`).toBe(callsAfterLoad);
  }
});

it("caches graph_node_get across kgKeys.all invalidations and clears cache on Refresh and sign-out", async () => {
  const { client } = renderKg("/kg/review");
  expect(await screen.findByText("fact-1")).toBeTruthy();

  const initialNodeCalls = calls.filter((c) => c.tool === "graph_node_get");
  expect(initialNodeCalls.length).toBeGreaterThan(0);
  expect(client.getQueryCache().findAll({ queryKey: kgNodeKeys.all }).length).toBeGreaterThan(0);

  // Accept fact-1 -> invalidates kgKeys.all, refetches kg_review_queue & kg_ontology_get,
  // and must repeat ZERO graph_node_get calls for already-seen nodes.
  calls = [];
  const factCard = document.getElementById("fact-fact-1")!;
  fireEvent.click(within(factCard).getByRole("button", { name: "Accept" }));
  expect(await screen.findByText("Fact accepted.")).toBeTruthy();
  await waitFor(() => {
    expect(calls.some((c) => c.tool === "kg_review_queue")).toBe(true);
    expect(calls.some((c) => c.tool === "kg_ontology_get")).toBe(true);
  });
  expect(calls.filter((c) => c.tool === "graph_node_get")).toHaveLength(0);

  // Explicit Refresh clears kgNodeKeys.all and DOES re-fetch graph_node_get.
  calls = [];
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => {
    expect(calls.filter((c) => c.tool === "graph_node_get").length).toBe(initialNodeCalls.length);
  });

  // Sign-out cache clear drops all ["kg-nodes", ...] entries.
  clearSignedOutCache(client);
  expect(client.getQueryCache().findAll({ queryKey: kgNodeKeys.all })).toHaveLength(0);
});

it("preserves review reasons across 202 ApprovalPending and route navigation, clears on 200 and sign-out", async () => {
  handlers.kg_fact_review = () => [202, { approval_id: 902, status: "pending" }];
  const { client, router } = renderKg("/kg/review");
  expect(await screen.findByText("fact-1")).toBeTruthy();

  const factCard = document.getElementById("fact-fact-1")!;
  fireEvent.change(within(factCard).getByLabelText("Reason"), {
    target: { value: "needs human signoff" },
  });
  fireEvent.click(within(factCard).getByRole("button", { name: "Accept" }));
  expect(await screen.findByRole("status", { name: "Approval required" })).toBeTruthy();
  expect(calls.find((c) => c.tool === "kg_fact_review")?.args).toEqual({
    fact_id: "fact-1",
    decision: "accept",
    reason: "needs human signoff",
  });

  // Navigate to /approvals/902 (unmounts KgReviewPage).
  fireEvent.click(screen.getByRole("link", { name: "Open approval #902" }));
  expect(await screen.findByText("Approval")).toBeTruthy();

  // Reasons entry stays cached with gcTime: Infinity while unmounted.
  const cachedReasonsQuery = client.getQueryCache().find({ queryKey: kgReviewReasonsKey });
  expect(cachedReasonsQuery?.options.gcTime).toBe(Infinity);
  expect(client.getQueryData(kgReviewReasonsKey)).toEqual({ "fact-1": "needs human signoff" });

  // Navigate back to /kg/review: reason is still populated and no automatic resubmit occurs.
  calls = [];
  await act(async () => {
    await router.navigate({ to: "/kg/review" });
  });
  expect(await screen.findByText("fact-1")).toBeTruthy();
  const returnedCard = document.getElementById("fact-fact-1")!;
  const input = within(returnedCard).getByLabelText("Reason") as HTMLInputElement;
  expect(input.value).toBe("needs human signoff");
  expect(calls.some((c) => c.tool === "kg_fact_review")).toBe(false);

  // Explicit Accept click after approval now completes (200) with exact same reason and clears it.
  handlers.kg_fact_review = () => [200, { ok: true }];
  fireEvent.click(within(returnedCard).getByRole("button", { name: "Accept" }));
  expect(await screen.findByText("Fact accepted.")).toBeTruthy();
  expect(calls.find((c) => c.tool === "kg_fact_review")?.args).toEqual({
    fact_id: "fact-1",
    decision: "accept",
    reason: "needs human signoff",
  });
  await waitFor(() => {
    expect((within(document.getElementById("fact-fact-1")!).getByLabelText("Reason") as HTMLInputElement).value).toBe("");
  });

  // Type a new reason, then sign out (clearSignedOutCache) -> saved reasons are cleared.
  fireEvent.change(within(document.getElementById("fact-fact-1")!).getByLabelText("Reason"), {
    target: { value: "draft reason before logout" },
  });
  expect(client.getQueryData(kgReviewReasonsKey)).toEqual({
    "fact-1": "draft reason before logout",
  });
  await act(async () => {
    await router.navigate({ to: "/approvals/$id", params: { id: "902" } });
  });
  clearSignedOutCache(client);
  expect(client.getQueryCache().findAll({ queryKey: kgReviewReasonsKey })).toHaveLength(0);
  await act(async () => {
    await router.navigate({ to: "/kg/review" });
  });
  expect(await screen.findByText("fact-1")).toBeTruthy();
  expect(
    (within(document.getElementById("fact-fact-1")!).getByLabelText("Reason") as HTMLInputElement)
      .value,
  ).toBe("");
});

it("links only published ontology classes on /kg and renders draft classes as plain text", async () => {
  renderKg("/kg");
  const classesSection = (await screen.findByRole("heading", { name: /^Classes/ })).closest(
    "section",
  )!;

  const publishedLink = within(classesSection).getByRole("link", { name: "Service" });
  expect(publishedLink.getAttribute("href")).toBe("/kg?q=Service&class=Service");

  expect(within(classesSection).getByText("DraftCluster")).toBeTruthy();
  expect(within(classesSection).queryByRole("link", { name: "DraftCluster" })).toBeNull();
});

it("disambiguates merge buttons when both entity labels match and keeps distinct labels concise", async () => {
  handlers.kg_review_queue = () => [
    200,
    {
      proposed_facts: [],
      proposed_merges: [
        {
          edge_id: "merge-same-ext",
          src_id: "ent-a1",
          src_label: "Acme",
          src_external_id: "ext-1",
          dst_id: "ent-a2",
          dst_label: " acme ",
          dst_external_id: "ext-2",
          score: 0.99,
          asserted_by: "extractor-1",
          valid_from: "2026-12-27T10:00:00Z",
          details: {},
        },
        {
          edge_id: "merge-same-id-fallback",
          src_id: "ent-b1",
          src_label: "Widget",
          dst_id: "ent-b2",
          dst_label: "Widget",
          score: 0.95,
          asserted_by: "extractor-1",
          valid_from: "2026-12-27T10:05:00Z",
          details: {},
        },
        {
          edge_id: "merge-distinct",
          src_id: "ent-c1",
          src_label: "Billing API",
          src_external_id: "Service:billing-api",
          dst_id: "ent-c2",
          dst_label: "Billing Service",
          dst_external_id: "Service:billing-svc",
          score: 0.91,
          asserted_by: "extractor-1",
          valid_from: "2026-12-27T10:10:00Z",
          details: {},
        },
      ],
      proposed_contradictions: [],
    },
  ];

  renderKg("/kg/review");
  expect(await screen.findByText("merge-same-ext")).toBeTruthy();

  const sameExtCard = document.getElementById("merge-merge-same-ext")!;
  expect(within(sameExtCard).getByRole("button", { name: "Merge into Acme (ext-1)" })).toBeTruthy();
  expect(within(sameExtCard).getByRole("button", { name: "Merge into acme (ext-2)" })).toBeTruthy();

  const fallbackCard = document.getElementById("merge-merge-same-id-fallback")!;
  expect(within(fallbackCard).getByRole("button", { name: "Merge into Widget (ent-b1)" })).toBeTruthy();
  expect(within(fallbackCard).getByRole("button", { name: "Merge into Widget (ent-b2)" })).toBeTruthy();

  const distinctCard = document.getElementById("merge-merge-distinct")!;
  expect(within(distinctCard).getByRole("button", { name: "Merge into Billing API" })).toBeTruthy();
  expect(within(distinctCard).getByRole("button", { name: "Merge into Billing Service" })).toBeTruthy();
});
