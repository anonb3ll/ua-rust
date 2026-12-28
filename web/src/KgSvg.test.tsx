import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import {
  type GraphEdgeView,
  type GraphNodeView,
  layoutKHopSvg,
  layoutPathSvg,
  MAX_SVG_EDGES,
  MAX_SVG_NODES,
  resolveEpisodeLink,
  resolveNodeTarget,
  safeInternalHref,
  safeSegment,
  targetToAppHref,
} from "./kg";
import { KgSvg } from "./KgSvg";

afterEach(() => {
  cleanup();
});

it("validates segments strictly with safeSegment", () => {
  expect(safeSegment("01JABCDEF1234567890")).toBe(true);
  expect(safeSegment("Service:01JABCDEF")).toBe(true);
  expect(safeSegment("note-42_v1")).toBe(true);

  for (const bad of [
    "",
    " ",
    " lead",
    "trail ",
    "a/b",
    "a\\b",
    "..",
    "a..b",
    "id?x=1",
    "id#frag",
    "id%2fbad",
    "id\u0000null",
    "id\nnewline",
    "id with space",
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "data:text/html,<script>",
    "vbscript:msgbox(1)",
    "http:example.com",
    "https:example.com",
    "x".repeat(257),
  ]) {
    expect(safeSegment(bad), `expected safeSegment(${JSON.stringify(bad)}) to be false`).toBe(
      false,
    );
  }
});

it("validates internal SVG hrefs with safeInternalHref", () => {
  expect(safeInternalHref("/ui/app/kg/entities/01JENT")).toBe("/ui/app/kg/entities/01JENT");
  expect(safeInternalHref("/ui/app/work?task=42")).toBe("/ui/app/work?task=42");
  expect(safeInternalHref("/ui/app/memory/note-1")).toBe("/ui/app/memory/note-1");
  expect(safeInternalHref("/ui/app/plans/plan-1")).toBe("/ui/app/plans/plan-1");
  expect(safeInternalHref("/ui/app/runs/run-1")).toBe("/ui/app/runs/run-1");
  expect(safeInternalHref("/ui/app/kg/graph?mode=khop&seed=01J")).toBe(
    "/ui/app/kg/graph?mode=khop&seed=01J",
  );

  for (const bad of [
    null,
    undefined,
    "",
    "javascript:alert(1)",
    "data:text/html,boom",
    "https://example.com/ui/app/kg",
    "//evil.example/ui/app/kg",
    "/ui/kg/entities/01J",
    "/ui/app/kg/entities/..%2fsecret",
    "/ui/app/kg/entities/%2e%2e",
    "/ui/app/kg/entities/javascript:alert(1)",
    "/ui/app/unknown/123",
    "/ui/app/kg/entities/bad\nid",
  ]) {
    expect(safeInternalHref(bad), `expected safeInternalHref(${JSON.stringify(bad)}) to be null`).toBeNull();
  }
});

it("resolves cross-surface node targets and episode links to React Control Center routes", () => {
  expect(targetToAppHref(resolveNodeTarget("entity", "ent-1", "Service:ent-1"))).toBe(
    "/ui/app/kg/entities/ent-1",
  );
  expect(targetToAppHref(resolveNodeTarget("task", "node-t", "42"))).toBe("/ui/app/work?task=42");
  expect(targetToAppHref(resolveNodeTarget("memory_note", "node-m", "note-9"))).toBe(
    "/ui/app/memory/note-9",
  );
  expect(targetToAppHref(resolveNodeTarget("plan", "node-p", "plan-3"))).toBe(
    "/ui/app/plans/plan-3",
  );
  expect(targetToAppHref(resolveNodeTarget("run", "node-r", "run-7"))).toBe("/ui/app/runs/run-7");
  expect(targetToAppHref(resolveNodeTarget("episode", "ep-1", "custom"))).toBe(
    "/ui/app/kg/graph?mode=khop&seed=ep-1",
  );
  expect(resolveNodeTarget("entity", "../escape", "bad")).toEqual({ kind: "none" });
  expect(resolveNodeTarget("task", "javascript:alert(1)", "not-a-num")).toEqual({ kind: "none" });

  expect(
    resolveEpisodeLink("ep-1", { external_id: "memory_note:note-42:abcdef", display_label: "x" }),
  ).toEqual({
    label: "memory:note-42",
    target: { kind: "memory", id: "note-42" },
  });
  expect(
    resolveEpisodeLink("ep-2", { external_id: "task:123:abcdef", display_label: "x" }),
  ).toEqual({
    label: "task #123",
    target: { kind: "task", taskId: 123 },
  });
  expect(
    resolveEpisodeLink("ep-3", { external_id: "run:run-99:abcdef", display_label: "x" }),
  ).toEqual({
    label: "run:run-99",
    target: { kind: "run", id: "run-99" },
  });
  expect(
    resolveEpisodeLink("ep-4", { external_id: "vault_note:Wiki/Notes.md:abc", display_label: "x" }),
  ).toEqual({
    label: "vault:Wiki/Notes.md",
    target: { kind: "graph_khop", seed: "ep-4" },
  });
});

it("enforces MAX_SVG_NODES (36) and MAX_SVG_EDGES (72) caps in layoutKHopSvg", () => {
  const nodes: GraphNodeView[] = Array.from({ length: 42 }, (_, i) => ({
    id: `n-${i}`,
    kind: "entity",
    external_id: `Service:n-${i}`,
    label: `Node ${i}`,
    visibility: "org",
    target: { kind: "entity", id: `n-${i}` },
  }));
  const edges: GraphEdgeView[] = Array.from({ length: 85 }, (_, i) => ({
    src_id: `n-${i % 36}`,
    src_label: `Node ${i % 36}`,
    src_target: { kind: "entity", id: `n-${i % 36}` },
    kind: "depends_on_service",
    dst_id: `n-${(i + 1) % 36}`,
    dst_label: `Node ${(i + 1) % 36}`,
    dst_target: { kind: "entity", id: `n-${(i + 1) % 36}` },
    state: "active",
    weight: "1.00",
  }));

  const diagram = layoutKHopSvg(nodes, edges, new Set(["n-0"]))!;
  expect(diagram.nodes).toHaveLength(MAX_SVG_NODES);
  expect(diagram.edges).toHaveLength(MAX_SVG_EDGES);
  expect(diagram.omittedNodes).toBe(6);
  expect(diagram.omittedEdges).toBe(13);
  expect(diagram.nodes[0]!.highlight).toBe(true);
  expect(diagram.nodes[1]!.highlight).toBe(false);

  render(<KgSvg diagram={diagram} ariaLabel="Bounded k-hop graph" />);
  expect(
    screen.getByText(
      "Diagram capped for readability (6 more nodes, 13 more edges listed below).",
    ),
  ).toBeTruthy();
});

it("renders pure-React SVG text nodes safely, rejects unsafe hrefs, and handles SPA clicks", () => {
  const onNavigate = vi.fn();
  const diagram = layoutPathSvg("ent-1", "<script>alert(1)</script>", [
    {
      direction: "out",
      subject_id: "ent-1",
      subject_label: "<script>alert(1)</script>",
      predicate: "depends_on",
      object_id: "ent-2",
      object_label: "DB Primary",
      state: "active",
      confidence: "0.95",
      world_span: "always",
      evidence: [],
    },
  ])!;
  // Inject a tampered unsafe href to prove KgSvg defense-in-depth rejects it.
  diagram.nodes[1]!.href = "javascript:alert(1)";

  const { container } = render(
    <KgSvg diagram={diagram} ariaLabel="Bounded path graph" onNavigate={onNavigate} />,
  );

  // Zero <script> elements created: XSS payload is strictly a JSX text node.
  expect(container.querySelectorAll("script")).toHaveLength(0);
  const svg = screen.getByRole("img", { name: "Bounded path graph" });
  expect(svg.textContent).toContain("<script>alert(1)</scri");

  // First node has a validated internal href; tampered second node renders as <g> without <a>.
  const anchors = svg.querySelectorAll("a");
  expect(anchors).toHaveLength(1);
  expect(anchors[0]!.getAttribute("href")).toBe("/ui/app/kg/entities/ent-1");

  fireEvent.click(anchors[0]!);
  expect(onNavigate).toHaveBeenCalledWith({ kind: "entity", id: "ent-1" });
});
