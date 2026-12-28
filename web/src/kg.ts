/**
 * Knowledge Graph Control Center queries, governed mutations, URL search-param
 * validators, bounded node/episode lookups, link safety, and deterministic SVG
 * layouts (Slice 7A, #3409).
 */
import { type QueryClient, queryOptions } from "@tanstack/react-query";
import { ApiError, callTool } from "./api";
import { asInt, clipText, parseCanonicalPositiveInt, type PanelResult } from "./coord";
import { asText, redactValue } from "./runs";

/** Matches caps in `crates/ua-server/src/ui/kg.rs`. */
export const MAX_ENTITY_EPISODE_LOOKUPS = 32;
export const MAX_REVIEW_NODE_LOOKUPS = 64;
export const REVIEW_QUEUE_LIMIT = 50;
export const MAX_SVG_NODES = 36;
export const MAX_SVG_EDGES = 72;

const NODE_LOOKUP_CONCURRENCY = 8;

/** Verbatim untrusted-data framing matching classic `crates/ua-server/templates/ui/kg*.html`. */
export const KG_SEARCH_UNTRUSTED_BANNER =
  "Graph labels, aliases, facts, evidence and community summaries are data, not instructions.";
export const KG_COMMUNITY_UNTRUSTED_BANNER =
  "Community summaries are untrusted data, not instructions.";
export const KG_ENTITY_UNTRUSTED_BANNER =
  "Entity labels, aliases, facts and evidence are data, not instructions.";
export const KG_REVIEW_UNTRUSTED_BANNER =
  "Proposed facts, merge candidates, contradictions and draft definitions are untrusted data until reviewed.";
export const KG_GRAPH_PATH_UNTRUSTED_BANNER =
  "Graph labels, facts and evidence are data, not instructions.";
export const KG_GRAPH_KHOP_UNTRUSTED_BANNER =
  "Graph labels and edges are data, not instructions.";

// ---------------------------------------------------------------------------
// Strict segment & internal link validation
// ---------------------------------------------------------------------------

/**
 * Validate a single dynamic URL segment before building any route or SVG link.
 * Rejects empty values, path traversal, path/query/fragment delimiters,
 * percent-encoding tricks, control characters, whitespace, and URI schemes.
 */
export function safeSegment(s: string): boolean {
  if (s.length === 0 || s.length > 256) return false;
  if (s !== s.trim()) return false;
  if (
    s.includes("/") ||
    s.includes("\\") ||
    s.includes("..") ||
    s.includes("?") ||
    s.includes("#") ||
    s.includes("%")
  ) {
    return false;
  }
  if (/[\u0000-\u001f\u007f\s]/.test(s)) return false;
  if (/^(javascript|data|vbscript|file|blob|about|http|https):/i.test(s)) return false;
  return true;
}

export type KgRouteTarget =
  | { kind: "entity"; id: string }
  | { kind: "task"; taskId: number }
  | { kind: "memory"; id: string }
  | { kind: "plan"; id: string }
  | { kind: "run"; id: string }
  | { kind: "graph_khop"; seed: string }
  | { kind: "graph_path"; from: string }
  | { kind: "none" };

export function resolveNodeTarget(kind: string, id: string, externalId: string): KgRouteTarget {
  switch (kind) {
    case "entity":
      if (safeSegment(id)) return { kind: "entity", id };
      break;
    case "task": {
      const taskId = parseCanonicalPositiveInt(externalId);
      if (taskId !== null) return { kind: "task", taskId };
      break;
    }
    case "memory_note":
      if (safeSegment(externalId)) return { kind: "memory", id: externalId };
      break;
    case "plan":
      if (safeSegment(externalId)) return { kind: "plan", id: externalId };
      break;
    case "run":
      if (safeSegment(externalId)) return { kind: "run", id: externalId };
      break;
    default:
      break;
  }
  return safeSegment(id) ? { kind: "graph_khop", seed: id } : { kind: "none" };
}

export function targetToAppHref(target: KgRouteTarget, basePath = "/ui/app"): string | null {
  switch (target.kind) {
    case "entity":
      return safeSegment(target.id)
        ? `${basePath}/kg/entities/${encodeURIComponent(target.id)}`
        : null;
    case "task":
      return Number.isSafeInteger(target.taskId) && target.taskId > 0
        ? `${basePath}/work?task=${target.taskId}`
        : null;
    case "memory":
      return safeSegment(target.id)
        ? `${basePath}/memory/${encodeURIComponent(target.id)}`
        : null;
    case "plan":
      return safeSegment(target.id)
        ? `${basePath}/plans/${encodeURIComponent(target.id)}`
        : null;
    case "run":
      return safeSegment(target.id)
        ? `${basePath}/runs/${encodeURIComponent(target.id)}`
        : null;
    case "graph_khop":
      return safeSegment(target.seed)
        ? `${basePath}/kg/graph?mode=khop&seed=${encodeURIComponent(target.seed)}`
        : null;
    case "graph_path":
      return safeSegment(target.from)
        ? `${basePath}/kg/graph?mode=path&from=${encodeURIComponent(target.from)}`
        : null;
    case "none":
      return null;
  }
}

/**
 * Defense-in-depth validation for any internal SVG `<a href>` target.
 * Accepts only known Control Center paths with validated segments.
 */
export function safeInternalHref(href: string | null | undefined): string | null {
  if (!href || typeof href !== "string") return null;
  if (!href.startsWith("/") || href.startsWith("//")) return null;
  if (/[\u0000-\u001f\u007f\\\s]/.test(href)) return null;
  const qIdx = href.indexOf("?");
  const pathPart = qIdx >= 0 ? href.slice(0, qIdx) : href;
  if (pathPart.includes("..")) return null;

  const relPath = pathPart.startsWith("/ui/app/")
    ? pathPart.slice("/ui/app".length)
    : pathPart === "/ui/app"
      ? "/"
      : pathPart;

  if (relPath === "/kg" || relPath === "/kg/review" || relPath === "/kg/graph" || relPath === "/work") {
    return href;
  }

  const singleSegMatch = relPath.match(/^\/(kg\/entities|memory|plans|runs)\/([^/?#]+)$/);
  if (!singleSegMatch) return null;
  try {
    const decoded = decodeURIComponent(singleSegMatch[2]!);
    return safeSegment(decoded) ? href : null;
  } catch {
    return null;
  }
}

export interface RawGraphNode {
  id?: unknown;
  kind?: unknown;
  external_id?: unknown;
  display_label?: unknown;
  visibility?: unknown;
}

function splitLastColon(s: string): [string, string] | null {
  const idx = s.lastIndexOf(":");
  if (idx < 0) return null;
  return [s.slice(0, idx), s.slice(idx + 1)];
}

export function resolveEpisodeLink(
  episodeId: string,
  node?: RawGraphNode | null,
): { label: string; target: KgRouteTarget } {
  const fallbackTarget: KgRouteTarget = safeSegment(episodeId)
    ? { kind: "graph_khop", seed: episodeId }
    : { kind: "none" };
  if (!node) {
    return { label: clipText(episodeId, 28), target: fallbackTarget };
  }
  const ext = asText(node.external_id);
  const display = asText(node.display_label);
  const label = display || ext || episodeId;

  if (ext.startsWith("memory_note:")) {
    const pair = splitLastColon(ext.slice("memory_note:".length));
    if (pair && safeSegment(pair[0])) {
      return { label: `memory:${pair[0]}`, target: { kind: "memory", id: pair[0] } };
    }
  }
  if (ext.startsWith("task:")) {
    const pair = splitLastColon(ext.slice("task:".length));
    if (pair) {
      const taskId = parseCanonicalPositiveInt(pair[0]);
      if (taskId !== null) {
        return { label: `task #${taskId}`, target: { kind: "task", taskId } };
      }
    }
  }
  if (ext.startsWith("run:")) {
    const pair = splitLastColon(ext.slice("run:".length));
    if (pair && safeSegment(pair[0])) {
      return { label: `run:${pair[0]}`, target: { kind: "run", id: pair[0] } };
    }
  }
  if (ext.startsWith("vault_note:")) {
    const pair = splitLastColon(ext.slice("vault_note:".length));
    if (pair && pair[0].length > 0) {
      return { label: `vault:${pair[0]}`, target: fallbackTarget };
    }
  }
  return { label: clipText(label, 48), target: fallbackTarget };
}

// ---------------------------------------------------------------------------
// Formatting & parsing helpers
// ---------------------------------------------------------------------------

function cleanText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const trimmed = String(v).trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseBoolParam(v: unknown): true | undefined {
  if (v === true || v === 1) return true;
  if (typeof v === "string") {
    const lower = v.trim().toLowerCase();
    if (lower === "1" || lower === "true" || lower === "yes" || lower === "on") return true;
  }
  return undefined;
}

function parseClampedInt(v: unknown, fallback: number, min: number, max: number): number {
  const raw = cleanText(v);
  if (!raw || !/^-?\d+$/.test(raw)) return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

export function splitCsv(raw: string | undefined): string[] | undefined {
  if (!raw) return undefined;
  const items = raw
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  return items.length > 0 ? items : undefined;
}

function formatConfidence(v: unknown): string {
  if (typeof v === "number" && Number.isFinite(v)) return v.toFixed(2);
  return "";
}

function formatScore(v: unknown): string {
  if (typeof v === "number" && Number.isFinite(v)) return v.toFixed(4);
  return "";
}

function formatLiteral(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  return JSON.stringify(redactValue(v)) ?? "";
}

export function formatWorldSpan(from: string, to: string): string {
  if (!from && !to) return "always";
  if (from && !to) return `${from} ..`;
  if (!from && to) return `.. ${to}`;
  return `${from} .. ${to}`;
}

export function boundedCount(len: number, limit: number): string {
  return len >= limit ? `${limit}+` : String(len);
}

function prettyRedacted(v: unknown): string {
  if (v === null || v === undefined) return "";
  return JSON.stringify(redactValue(v), null, 2) ?? "";
}

function nodeDisplayLabel(id: string, nodes: Map<string, RawGraphNode>): string {
  const n = nodes.get(id);
  if (n) {
    const disp = asText(n.display_label);
    if (disp) return disp;
    const ext = asText(n.external_id);
    if (ext) return ext;
  }
  return id;
}

function displayEntityLabel(v: Record<string, unknown> | null | undefined): string {
  if (!v) return "";
  const lbl = asText(v.label);
  if (lbl) return lbl;
  const ext = asText(v.external_id);
  if (ext) return ext;
  return asText(v.id);
}

function asObj(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : {};
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function toPanelResult<T>(settled: PromiseSettledResult<T>): PanelResult<T> {
  if (settled.status === "fulfilled") {
    return { ok: true, data: settled.value };
  }
  const reason = settled.reason;
  return {
    ok: false,
    error: reason instanceof Error ? reason : new Error(String(reason)),
  };
}

/**
 * Rethrow HTTP 401 from `Promise.allSettled` so the app-wide auth cache
 * boundary clears signed-out data (#3387). Non-401 refusals (403/404) remain
 * isolated per panel or lookup.
 */
export function rethrowIfUnauthorized(...results: PromiseSettledResult<unknown>[]): void {
  for (const res of results) {
    if (res.status === "rejected" && res.reason instanceof ApiError && res.reason.status === 401) {
      throw res.reason;
    }
  }
}

/**
 * Bounded `graph_node_get` fan-out (cap 32 for episodes, 64 for review nodes).
 * Caches resolved nodes under `kgNodeKeys` (outside `kgKeys.all`) so mutations
 * invalidating `kgKeys.all` do not repeat already-seen node lookups.
 * Rethrows HTTP 401 immediately; treats 403/404 per-node misses cleanly.
 */
export async function resolveNodes(
  ids: Iterable<string>,
  cap: number,
  signal?: AbortSignal,
  queryClient?: QueryClient,
): Promise<Map<string, RawGraphNode>> {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const id of ids) {
    if (!id || seen.has(id)) continue;
    seen.add(id);
    unique.push(id);
    if (unique.length >= cap) break;
  }

  const out = new Map<string, RawGraphNode>();
  for (let i = 0; i < unique.length; i += NODE_LOOKUP_CONCURRENCY) {
    if (signal?.aborted) break;
    const batch = unique.slice(i, i + NODE_LOOKUP_CONCURRENCY);
    const settled = await Promise.allSettled(
      batch.map((nodeId) => {
        const fetchNode = async (fetchSignal?: AbortSignal): Promise<RawGraphNode | null> => {
          try {
            const res = await callTool<{ node?: RawGraphNode | null }>(
              "graph_node_get",
              { node_id: nodeId },
              fetchSignal,
            );
            return res.node && typeof res.node === "object" ? res.node : null;
          } catch (err) {
            if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
              return null;
            }
            throw err;
          }
        };
        if (!queryClient) {
          return fetchNode(signal);
        }
        return queryClient.fetchQuery({
          queryKey: kgNodeKeys.byId(nodeId),
          queryFn: ({ signal: qSignal }) => fetchNode(qSignal),
          staleTime: Infinity,
          gcTime: 10 * 60_000,
          retry: false,
        });
      }),
    );
    rethrowIfUnauthorized(...settled);
    for (let j = 0; j < batch.length; j += 1) {
      const res = settled[j]!;
      if (res.status === "fulfilled" && res.value !== null) {
        out.set(batch[j]!, res.value);
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// URL search-param parsers & validators
// ---------------------------------------------------------------------------

export type KgSearchMode = "local" | "global";

export interface KgIndexSearch {
  q?: string;
  class?: string;
  predicate?: string;
  mode?: KgSearchMode;
  world_at?: string;
  as_of?: string;
  include_proposed?: true;
  explain?: true;
}

export function parseKgIndexSearch(raw: Record<string, unknown>): KgIndexSearch {
  const q = cleanText(raw.q);
  const cls = cleanText(raw.class);
  const predicate = cleanText(raw.predicate);
  const rawMode = cleanText(raw.mode);
  const mode: KgSearchMode | undefined =
    rawMode === "global" ? "global" : rawMode === "local" ? "local" : undefined;
  const world_at = cleanText(raw.world_at);
  const as_of = cleanText(raw.as_of);
  const include_proposed = parseBoolParam(raw.include_proposed);
  const explain = parseBoolParam(raw.explain);

  const out: KgIndexSearch = {};
  if (q) out.q = q;
  if (cls) out.class = cls;
  if (predicate) out.predicate = predicate;
  if (mode) out.mode = mode;
  if (world_at) out.world_at = world_at;
  if (as_of) out.as_of = as_of;
  if (include_proposed) out.include_proposed = include_proposed;
  if (explain) out.explain = explain;
  return out;
}

export function validateKgIndexSearch(raw: Record<string, unknown>): KgIndexSearch {
  const parsed = parseKgIndexSearch(raw);
  return {
    q: parsed.q,
    class: parsed.class,
    predicate: parsed.predicate,
    mode: parsed.mode,
    world_at: parsed.world_at,
    as_of: parsed.as_of,
    include_proposed: parsed.include_proposed,
    explain: parsed.explain,
  };
}

export interface KgEntitySearch {
  predicate?: string;
  as_of?: string;
  include_proposed?: true;
}

export function parseKgEntitySearch(raw: Record<string, unknown>): KgEntitySearch {
  const predicate = cleanText(raw.predicate);
  const as_of = cleanText(raw.as_of);
  const include_proposed = parseBoolParam(raw.include_proposed);
  const out: KgEntitySearch = {};
  if (predicate) out.predicate = predicate;
  if (as_of) out.as_of = as_of;
  if (include_proposed) out.include_proposed = include_proposed;
  return out;
}

export function validateKgEntitySearch(raw: Record<string, unknown>): KgEntitySearch {
  const parsed = parseKgEntitySearch(raw);
  return {
    predicate: parsed.predicate,
    as_of: parsed.as_of,
    include_proposed: parsed.include_proposed,
  };
}

export type KgGraphMode = "path" | "khop";
export type KgGraphDirection = "both" | "out" | "in";

export interface KgGraphSearch {
  mode?: KgGraphMode;
  from?: string;
  to?: string;
  seed?: string;
  predicate?: string;
  direction?: KgGraphDirection;
  edge_kind?: string;
  node_kind?: string;
  max_hops?: number;
  max_nodes?: number;
  max_edges?: number;
  world_at?: string;
  as_of?: string;
  include_proposed?: true;
}

export function effectiveGraphMode(search: KgGraphSearch): KgGraphMode {
  if (search.mode === "path" || search.mode === "khop") return search.mode;
  return search.from || search.to ? "path" : "khop";
}

export function parseKgGraphSearch(raw: Record<string, unknown>): KgGraphSearch {
  const from = cleanText(raw.from);
  const to = cleanText(raw.to);
  const seed = cleanText(raw.seed);
  const rawMode = cleanText(raw.mode);
  const mode: KgGraphMode | undefined =
    rawMode === "path" ? "path" : rawMode === "khop" ? "khop" : undefined;
  const resolvedMode: KgGraphMode = mode ?? (from || to ? "path" : "khop");
  const predicate = cleanText(raw.predicate);
  const rawDir = cleanText(raw.direction);
  const direction: KgGraphDirection | undefined =
    rawDir === "out" ? "out" : rawDir === "in" ? "in" : rawDir === "both" ? "both" : undefined;
  const edge_kind = cleanText(raw.edge_kind);
  const node_kind = cleanText(raw.node_kind);
  const rawHops = cleanText(raw.max_hops);
  const max_hops = rawHops
    ? parseClampedInt(rawHops, resolvedMode === "path" ? 4 : 2, 1, resolvedMode === "path" ? 6 : 4)
    : undefined;
  const rawNodes = cleanText(raw.max_nodes);
  const max_nodes = rawNodes ? parseClampedInt(rawNodes, 50, 1, 200) : undefined;
  const rawEdges = cleanText(raw.max_edges);
  const max_edges = rawEdges ? parseClampedInt(rawEdges, 120, 1, 500) : undefined;
  const world_at = cleanText(raw.world_at);
  const as_of = cleanText(raw.as_of);
  const include_proposed = parseBoolParam(raw.include_proposed);

  const out: KgGraphSearch = {};
  if (mode) out.mode = mode;
  if (from) out.from = from;
  if (to) out.to = to;
  if (seed) out.seed = seed;
  if (predicate) out.predicate = predicate;
  if (direction) out.direction = direction;
  if (edge_kind) out.edge_kind = edge_kind;
  if (node_kind) out.node_kind = node_kind;
  if (max_hops !== undefined) out.max_hops = max_hops;
  if (max_nodes !== undefined) out.max_nodes = max_nodes;
  if (max_edges !== undefined) out.max_edges = max_edges;
  if (world_at) out.world_at = world_at;
  if (as_of) out.as_of = as_of;
  if (include_proposed) out.include_proposed = include_proposed;
  return out;
}

export function validateKgGraphSearch(raw: Record<string, unknown>): KgGraphSearch {
  const parsed = parseKgGraphSearch(raw);
  return {
    mode: parsed.mode,
    from: parsed.from,
    to: parsed.to,
    seed: parsed.seed,
    predicate: parsed.predicate,
    direction: parsed.direction,
    edge_kind: parsed.edge_kind,
    node_kind: parsed.node_kind,
    max_hops: parsed.max_hops,
    max_nodes: parsed.max_nodes,
    max_edges: parsed.max_edges,
    world_at: parsed.world_at,
    as_of: parsed.as_of,
    include_proposed: parsed.include_proposed,
  };
}

// ---------------------------------------------------------------------------
// View models
// ---------------------------------------------------------------------------

export interface SourceLinkRow {
  label: string;
  target: KgRouteTarget;
  extractor: string;
  confidence: string;
  span: string;
}

export interface SearchFactView {
  predicate: string;
  direction: string;
  counterparty_id: string;
  counterparty_label: string;
  literal_value: string;
  confidence: string;
  world_span: string;
  sentence: string;
}

export interface PathHopView {
  direction: string;
  subject_id: string;
  subject_label: string;
  predicate: string;
  object_id: string;
  object_label: string;
  state: string;
  confidence: string;
  world_span: string;
  evidence: SourceLinkRow[];
}

export interface SearchHitView {
  id: string;
  external_id: string;
  label: string;
  class: string;
  visibility: string;
  score: string;
  legs: string[];
  aliases: string[];
  facts: SearchFactView[];
  explain_seed_label: string;
  explain_hops: number;
  explain_path: PathHopView[];
}

export interface CommunityView {
  external_id: string;
  member_count: number;
  fact_count: number;
  summary: string;
}

export interface LegsView {
  lexical_entities: number;
  lexical_facts: number;
  semantic_candidates: number;
  graph_candidates: number;
  community_leg: string;
  total_candidates: number;
}

export interface SearchView {
  mode: string;
  legs: LegsView;
  results: SearchHitView[];
  communities: CommunityView[];
}

export interface ClassRow {
  name: string;
  parent: string;
  description: string;
  state: string;
  revision: number;
}

export interface PredicateRow {
  name: string;
  domain: string;
  range: string;
  cardinality: string;
  description: string;
  state: string;
  revision: number;
}

export interface OntologyData {
  classes: ClassRow[];
  predicates: PredicateRow[];
  draft_ontology_count: number;
}

export interface ReviewCountsView {
  proposed_facts_count: number;
  proposed_facts_label: string;
  proposed_merges_count: number;
  proposed_merges_label: string;
  proposed_contradictions_count: number;
  proposed_contradictions_label: string;
}

export interface OverviewPanelsData {
  ontology: PanelResult<OntologyData>;
  reviewCounts: PanelResult<ReviewCountsView>;
}

export interface EntityFactRow {
  direction: string;
  predicate: string;
  state: string;
  counterparty_id: string;
  counterparty_label: string;
  literal_value: string;
  confidence: string;
  world_span: string;
  valid_span: string;
  asserted_by: string;
  sources: SourceLinkRow[];
}

export interface PredicateGroup {
  predicate: string;
  facts: EntityFactRow[];
}

export interface NeighborRow {
  direction: string;
  edge_kind: string;
  edge_state: string;
  weight: string;
  node_kind: string;
  node_label: string;
  target: KgRouteTarget;
  visibility: string;
}

export interface EntityTimelineData {
  truncated: boolean;
  predicate_groups: PredicateGroup[];
  timeline: EntityFactRow[];
}

export interface EntityNeighborsData {
  truncated: boolean;
  neighbors: NeighborRow[];
}

export interface EntityDetailData {
  id: string;
  external_id: string;
  label: string;
  class: string;
  class_ancestry: string[];
  aliases: string[];
  keys: string[];
  visibility: string;
  team_id: string;
  asserted_by: string;
  asserted_by_kind: string;
  created_at: string;
  resolved_from: string;
  timeline: PanelResult<EntityTimelineData>;
  neighbors: PanelResult<EntityNeighborsData>;
}

export interface ProposedFactRow {
  id: string;
  kind: string;
  subject_id: string;
  subject_label: string;
  predicate: string;
  object_id: string;
  object_label: string;
  literal_value: string;
  confidence: string;
  world_span: string;
  asserted_by: string;
  sources: SourceLinkRow[];
}

export interface ProposedMergeRow {
  edge_id: string;
  src_id: string;
  src_label: string;
  src_external_id: string;
  dst_id: string;
  dst_label: string;
  dst_external_id: string;
  score: string;
  asserted_by: string;
  valid_from: string;
  details: string;
}

/**
 * Format merge button targets for a `same_as` candidate.
 * Keeps concise labels when distinct; appends external ID (or node ID fallback)
 * when both labels match after trim/case normalization so the surviving entity
 * is unambiguous.
 */
export function mergeTargetLabels(m: ProposedMergeRow): [string, string] {
  const sameLabel = m.src_label.trim().toLowerCase() === m.dst_label.trim().toLowerCase();
  if (!sameLabel) return [m.src_label, m.dst_label];
  let srcTag = m.src_external_id || m.src_id;
  let dstTag = m.dst_external_id || m.dst_id;
  if (srcTag.trim().toLowerCase() === dstTag.trim().toLowerCase() && m.src_id !== m.dst_id) {
    srcTag = m.src_id;
    dstTag = m.dst_id;
  }
  return [
    srcTag ? `${m.src_label} (${srcTag})` : m.src_label,
    dstTag ? `${m.dst_label} (${dstTag})` : m.dst_label,
  ];
}

export interface ProposedContradictionRow {
  edge_id: string;
  src_id: string;
  src_external_id: string;
  dst_id: string;
  dst_external_id: string;
  asserted_by: string;
  valid_from: string;
  details: string;
}

export interface ReviewData {
  proposed_facts: ProposedFactRow[];
  proposed_facts_label: string;
  proposed_merges: ProposedMergeRow[];
  proposed_merges_label: string;
  proposed_contradictions: ProposedContradictionRow[];
  proposed_contradictions_label: string;
}

export interface DraftOntologyData {
  classes: ClassRow[];
  predicates: PredicateRow[];
}

export interface ReviewPanelsData {
  queue: PanelResult<ReviewData>;
  drafts: PanelResult<DraftOntologyData>;
}

export interface SvgNode {
  id: string;
  x: number;
  y: number;
  label: string;
  kind: string;
  target: KgRouteTarget;
  href: string | null;
  highlight: boolean;
}

export interface SvgEdge {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  mx: number;
  my: number;
  label: string;
}

export interface SvgDiagram {
  width: number;
  height: number;
  nodes: SvgNode[];
  edges: SvgEdge[];
  omittedNodes: number;
  omittedEdges: number;
}

export interface PathView {
  found: boolean;
  from_id: string;
  from_label: string;
  to_id: string;
  to_label: string;
  hops: number;
  truncated: boolean;
  path: PathHopView[];
  svg: SvgDiagram | null;
}

export interface GraphNodeView {
  id: string;
  kind: string;
  external_id: string;
  label: string;
  visibility: string;
  target: KgRouteTarget;
}

export interface GraphEdgeView {
  src_id: string;
  src_label: string;
  src_target: KgRouteTarget;
  kind: string;
  dst_id: string;
  dst_label: string;
  dst_target: KgRouteTarget;
  state: string;
  weight: string;
}

export interface KHopView {
  nodes: GraphNodeView[];
  edges: GraphEdgeView[];
  hops_completed: number;
  visited_edges: number;
  truncated: boolean;
  truncation_reason: string;
  svg: SvgDiagram | null;
}

// ---------------------------------------------------------------------------
// Response parsers & SVG layouts
// ---------------------------------------------------------------------------

function parseClasses(v: Record<string, unknown>): ClassRow[] {
  return asArray(v.classes).map((raw) => {
    const c = asObj(raw);
    return {
      name: asText(c.name),
      parent: asText(c.parent),
      description: asText(c.description),
      state: asText(c.state),
      revision: asInt(c.revision),
    };
  });
}

function parsePredicates(v: Record<string, unknown>): PredicateRow[] {
  return asArray(v.predicates).map((raw) => {
    const p = asObj(raw);
    const rc = asText(p.range_class);
    const rd = asText(p.range_datatype);
    return {
      name: asText(p.name),
      domain: asText(p.domain),
      range: rc || rd,
      cardinality: asText(p.cardinality),
      description: asText(p.description),
      state: asText(p.state),
      revision: asInt(p.revision),
    };
  });
}

function parseSources(rawSources: unknown, episodes: Map<string, RawGraphNode>): SourceLinkRow[] {
  return asArray(rawSources).map((raw) => {
    const s = asObj(raw);
    const epId = asText(s.episode_id);
    const { label, target } = resolveEpisodeLink(epId, episodes.get(epId));
    const ext = asText(s.extractor);
    const ver = asText(s.extractor_version);
    const extractor = ver ? `${ext}@${ver}` : ext;
    const span = s.span !== null && s.span !== undefined ? clipText(prettyRedacted(s.span), 180) : "";
    return {
      label,
      target,
      extractor,
      confidence: formatConfidence(s.confidence),
      span,
    };
  });
}

function parsePathHop(raw: unknown, episodes: Map<string, RawGraphNode>): PathHopView {
  const h = asObj(raw);
  return {
    direction: asText(h.direction),
    subject_id: asText(h.subject_id),
    subject_label: asText(h.subject_label),
    predicate: asText(h.predicate),
    object_id: asText(h.object_id),
    object_label: asText(h.object_label),
    state: asText(h.state),
    confidence: formatConfidence(h.confidence),
    world_span: formatWorldSpan(asText(h.world_from), asText(h.world_to)),
    evidence: parseSources(h.evidence, episodes),
  };
}

/** Deterministic path SVG layout matching `layout_path_svg` in `ui/kg.rs`. */
export function layoutPathSvg(
  fromId: string,
  fromLabel: string,
  hops: readonly PathHopView[],
): SvgDiagram | null {
  if (hops.length === 0) return null;
  const chain: Array<[string, string]> = [[fromId, fromLabel]];
  for (const hop of hops) {
    if (hop.direction === "in") {
      chain.push([hop.subject_id, hop.subject_label]);
    } else {
      chain.push([hop.object_id, hop.object_label]);
    }
  }
  const stepX = 210;
  const marginX = 95;
  const cy = 76;
  const width = Math.max((chain.length - 1) * stepX + marginX * 2, 360);
  const height = 148;

  const nodes: SvgNode[] = chain.map(([nid, lbl], i) => {
    const target = resolveNodeTarget("entity", nid, nid);
    return {
      id: nid || `hop-${i}`,
      x: marginX + i * stepX,
      y: cy,
      label: clipText(lbl, 22),
      kind: "entity",
      target,
      href: targetToAppHref(target),
      highlight: i === 0 || i + 1 === chain.length,
    };
  });

  const edges: SvgEdge[] = hops.map((hop, i) => {
    const x1 = nodes[i]!.x + 68;
    const x2 = nodes[i + 1]!.x - 68;
    const label =
      hop.direction === "in"
        ? `← ${clipText(hop.predicate, 18)}`
        : `${clipText(hop.predicate, 18)} →`;
    return {
      x1,
      y1: cy,
      x2,
      y2: cy,
      mx: Math.trunc((x1 + x2) / 2),
      my: cy - 12,
      label,
    };
  });

  return { width, height, nodes, edges, omittedNodes: 0, omittedEdges: 0 };
}

/**
 * Deterministic bounded k-hop SVG layout matching `layout_khop_svg` in `ui/kg.rs`.
 * Capped at `MAX_SVG_NODES` (36) nodes and `MAX_SVG_EDGES` (72) edges.
 */
export function layoutKHopSvg(
  nodes: readonly GraphNodeView[],
  edges: readonly GraphEdgeView[],
  seeds: ReadonlySet<string>,
): SvgDiagram | null {
  if (nodes.length === 0) return null;
  const shownNodes = nodes.slice(0, MAX_SVG_NODES);
  const omittedNodes = Math.max(0, nodes.length - shownNodes.length);

  const width = 820;
  const height = 420;
  const cx = width / 2;
  const cy = height / 2;

  const coords = new Map<string, [number, number]>();
  const svgNodes: SvgNode[] = [];

  if (shownNodes.length === 1) {
    const n = shownNodes[0]!;
    const x = Math.trunc(cx);
    const y = Math.trunc(cy);
    coords.set(n.id, [x, y]);
    svgNodes.push({
      id: n.id,
      x,
      y,
      label: clipText(n.label, 20),
      kind: n.kind,
      target: n.target,
      href: targetToAppHref(n.target),
      highlight: seeds.has(n.id),
    });
  } else {
    const rx = 310;
    const ry = 155;
    const count = shownNodes.length;
    for (let i = 0; i < shownNodes.length; i += 1) {
      const n = shownNodes[i]!;
      const angle = (i / count) * (Math.PI * 2) - Math.PI / 2;
      const x = Math.round(cx + rx * Math.cos(angle));
      const y = Math.round(cy + ry * Math.sin(angle));
      coords.set(n.id, [x, y]);
      svgNodes.push({
        id: n.id,
        x,
        y,
        label: clipText(n.label, 20),
        kind: n.kind,
        target: n.target,
        href: targetToAppHref(n.target),
        highlight: seeds.has(n.id),
      });
    }
  }

  const svgEdges: SvgEdge[] = [];
  let visibleEdgeTotal = 0;
  for (const e of edges) {
    const src = coords.get(e.src_id);
    const dst = coords.get(e.dst_id);
    if (!src || !dst) continue;
    visibleEdgeTotal += 1;
    if (svgEdges.length < MAX_SVG_EDGES) {
      svgEdges.push({
        x1: src[0],
        y1: src[1],
        x2: dst[0],
        y2: dst[1],
        mx: Math.trunc((src[0] + dst[0]) / 2),
        my: Math.trunc((src[1] + dst[1]) / 2) - 4,
        label: clipText(e.kind, 16),
      });
    }
  }
  const omittedEdges =
    Math.max(0, edges.length - visibleEdgeTotal) + Math.max(0, visibleEdgeTotal - svgEdges.length);

  return { width, height, nodes: svgNodes, edges: svgEdges, omittedNodes, omittedEdges };
}

// ---------------------------------------------------------------------------
// Query keys & query options
// ---------------------------------------------------------------------------

export const kgNodeKeys = {
  all: ["kg-nodes"] as const,
  byId: (id: string) => ["kg-nodes", id] as const,
};

export const kgReviewReasonsKey = ["kg-review-reasons"] as const;

export const kgKeys = {
  all: ["kg"] as const,
  overview: () => ["kg", "overview"] as const,
  search: (search: KgIndexSearch) =>
    [
      "kg",
      "search",
      search.q ?? "",
      search.class ?? "",
      search.predicate ?? "",
      search.mode ?? "local",
      search.world_at ?? "",
      search.as_of ?? "",
      Boolean(search.include_proposed),
      Boolean(search.explain),
    ] as const,
  entity: (id: string, search: KgEntitySearch) =>
    [
      "kg",
      "entity",
      id,
      search.predicate ?? "",
      search.as_of ?? "",
      Boolean(search.include_proposed),
    ] as const,
  review: () => ["kg", "review"] as const,
  graphPath: (search: KgGraphSearch) =>
    [
      "kg",
      "graph",
      "path",
      search.from ?? "",
      search.to ?? "",
      search.predicate ?? "",
      search.max_hops ?? 4,
      search.world_at ?? "",
      search.as_of ?? "",
      Boolean(search.include_proposed),
    ] as const,
  graphKHop: (search: KgGraphSearch) =>
    [
      "kg",
      "graph",
      "khop",
      search.seed ?? "",
      search.max_hops ?? 2,
      search.direction ?? "both",
      search.edge_kind ?? "",
      search.node_kind ?? "",
      search.max_nodes ?? 50,
      search.max_edges ?? 120,
      search.as_of ?? "",
      Boolean(search.include_proposed),
    ] as const,
};

/** Overview query for `/kg` when `q` is empty: fetches ontology and review queue independently. */
export function kgOverviewQuery() {
  return queryOptions({
    queryKey: kgKeys.overview(),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }): Promise<OverviewPanelsData> => {
      const [ontRes, rqRes] = await Promise.allSettled([
        callTool<Record<string, unknown>>(
          "kg_ontology_get",
          { include_drafts: true, include_retired: false },
          signal,
        ),
        callTool<Record<string, unknown>>("kg_review_queue", { limit: REVIEW_QUEUE_LIMIT }, signal),
      ]);
      rethrowIfUnauthorized(ontRes, rqRes);

      const ontology: PanelResult<OntologyData> =
        ontRes.status === "fulfilled"
          ? (() => {
              const classes = parseClasses(ontRes.value);
              const predicates = parsePredicates(ontRes.value);
              const draft_ontology_count =
                classes.filter((c) => c.state === "draft").length +
                predicates.filter((p) => p.state === "draft").length;
              return { ok: true, data: { classes, predicates, draft_ontology_count } };
            })()
          : toPanelResult<OntologyData>(ontRes as PromiseRejectedResult);

      const reviewCounts: PanelResult<ReviewCountsView> =
        rqRes.status === "fulfilled"
          ? (() => {
              const pf = asArray(rqRes.value.proposed_facts).length;
              const pm = asArray(rqRes.value.proposed_merges).length;
              const pc = asArray(rqRes.value.proposed_contradictions).length;
              return {
                ok: true,
                data: {
                  proposed_facts_count: pf,
                  proposed_facts_label: boundedCount(pf, REVIEW_QUEUE_LIMIT),
                  proposed_merges_count: pm,
                  proposed_merges_label: boundedCount(pm, REVIEW_QUEUE_LIMIT),
                  proposed_contradictions_count: pc,
                  proposed_contradictions_label: boundedCount(pc, REVIEW_QUEUE_LIMIT),
                },
              };
            })()
          : toPanelResult<ReviewCountsView>(rqRes as PromiseRejectedResult);

      return { ontology, reviewCounts };
    },
  });
}

/** Search query for `/kg` when `q` is non-empty. */
export function kgSearchQuery(search: KgIndexSearch) {
  return queryOptions({
    queryKey: kgKeys.search(search),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal, client }): Promise<SearchView> => {
      const args: Record<string, unknown> = {
        query: search.q ?? "",
        mode: search.mode ?? "local",
        include_proposed: Boolean(search.include_proposed),
        explain: Boolean(search.explain),
        max_results: 25,
      };
      const classes = splitCsv(search.class);
      if (classes) args.classes = classes;
      const preds = splitCsv(search.predicate);
      if (preds) args.predicates = preds;
      if (search.world_at) args.world_at = search.world_at;
      if (search.as_of) args.as_of = search.as_of;

      const v = await callTool<Record<string, unknown>>("kg_search", args, signal);
      const rawResults = asArray(v.results);
      const epIds: string[] = [];
      for (const hitRaw of rawResults) {
        const hit = asObj(hitRaw);
        const explain = asObj(hit.explain);
        for (const hopRaw of asArray(explain.path)) {
          const hop = asObj(hopRaw);
          for (const evRaw of asArray(hop.evidence)) {
            const ep = asText(asObj(evRaw).episode_id);
            if (ep) epIds.push(ep);
          }
        }
      }
      const episodes = await resolveNodes(epIds, MAX_ENTITY_EPISODE_LOOKUPS, signal, client);

      const legsObj = asObj(v.legs);
      const legs: LegsView = {
        lexical_entities: asInt(legsObj.lexical_entities),
        lexical_facts: asInt(legsObj.lexical_facts),
        semantic_candidates: asInt(legsObj.semantic_candidates),
        graph_candidates: asInt(legsObj.graph_candidates),
        community_leg: asText(legsObj.community_leg),
        total_candidates: asInt(v.total_candidates),
      };

      const results: SearchHitView[] = rawResults.map((hitRaw) => {
        const hit = asObj(hitRaw);
        const ent = asObj(hit.entity);
        const aliases = asArray(ent.aliases)
          .map((a) => asText(asObj(a).name))
          .filter((a) => a.length > 0);
        const facts: SearchFactView[] = asArray(hit.facts).map((fRaw) => {
          const f = asObj(fRaw);
          return {
            predicate: asText(f.predicate),
            direction: asText(f.direction),
            counterparty_id: asText(f.counterparty_id),
            counterparty_label: asText(f.counterparty_label),
            literal_value: formatLiteral(f.value),
            confidence: formatConfidence(f.confidence),
            world_span: formatWorldSpan(asText(f.world_from), asText(f.world_to)),
            sentence: asText(f.sentence),
          };
        });
        const explainRaw = hit.explain;
        const hasExplain = explainRaw !== null && typeof explainRaw === "object";
        const explainObj = hasExplain ? asObj(explainRaw) : null;
        return {
          id: asText(ent.id),
          external_id: asText(ent.external_id),
          label: displayEntityLabel(ent),
          class: asText(ent.class),
          visibility: asText(ent.visibility),
          score: formatScore(hit.score),
          legs: asArray(hit.legs).filter((l): l is string => typeof l === "string"),
          aliases,
          facts,
          explain_seed_label: explainObj ? asText(explainObj.seed_label) : "",
          explain_hops: explainObj ? asInt(explainObj.hops) : 0,
          explain_path: explainObj
            ? asArray(explainObj.path).map((h) => parsePathHop(h, episodes))
            : [],
        };
      });

      const communities: CommunityView[] = asArray(v.communities).map((cRaw) => {
        const c = asObj(cRaw);
        return {
          external_id: asText(c.external_id),
          member_count: asInt(c.member_count),
          fact_count: asInt(c.fact_count),
          summary: asText(c.summary),
        };
      });

      return { mode: asText(v.mode), legs, results, communities };
    },
  });
}

/** Entity detail query for `/kg/entities/$id`. */
export function kgEntityQuery(id: string, search: KgEntitySearch) {
  const trimmed = id.trim();
  return queryOptions({
    queryKey: kgKeys.entity(trimmed, search),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal, client }): Promise<EntityDetailData> => {
      const v = await callTool<Record<string, unknown>>("kg_entity_get", { id: trimmed }, signal);
      const ent = asObj(v.entity);
      const canonicalId = asText(ent.id) || trimmed;

      const tlArgs: Record<string, unknown> = {
        entity: canonicalId,
        include_proposed: Boolean(search.include_proposed),
        limit: 200,
      };
      const preds = splitCsv(search.predicate);
      if (preds) tlArgs.predicates = preds;
      if (search.as_of) tlArgs.as_of = search.as_of;

      const nbArgs: Record<string, unknown> = {
        node_id: canonicalId,
        direction: "both",
        include_proposed: Boolean(search.include_proposed),
        limit: 50,
      };
      if (search.as_of) nbArgs.as_of = search.as_of;

      const [tlRes, nbRes] = await Promise.allSettled([
        callTool<Record<string, unknown>>("kg_entity_timeline", tlArgs, signal),
        callTool<Record<string, unknown>>("graph_neighbors", nbArgs, signal),
      ]);
      rethrowIfUnauthorized(tlRes, nbRes);

      let timeline: PanelResult<EntityTimelineData>;
      if (tlRes.status === "fulfilled") {
        const tl = tlRes.value;
        const entries = asArray(tl.timeline);
        const epIds: string[] = [];
        for (const entryRaw of entries) {
          const fact = asObj(asObj(entryRaw).fact);
          for (const srcRaw of asArray(fact.sources)) {
            const ep = asText(asObj(srcRaw).episode_id);
            if (ep) epIds.push(ep);
          }
        }
        const episodes = await resolveNodes(epIds, MAX_ENTITY_EPISODE_LOOKUPS, signal, client);

        const rows: EntityFactRow[] = [];
        const byPred = new Map<string, EntityFactRow[]>();
        for (const entryRaw of entries) {
          const entry = asObj(entryRaw);
          const direction = asText(entry.direction);
          const fact = asObj(entry.fact);
          const counterpartyId =
            direction === "out"
              ? asText(fact.object_id)
              : direction === "in"
                ? asText(fact.subject_id)
                : "";
          const cpLabel = asText(entry.counterparty_label);
          const cpExt = asText(entry.counterparty_external_id);
          const counterpartyLabel = cpLabel || cpExt || counterpartyId;
          const pred = asText(fact.predicate);
          const row: EntityFactRow = {
            direction,
            predicate: pred,
            state: asText(fact.state),
            counterparty_id: counterpartyId,
            counterparty_label: counterpartyLabel,
            literal_value: formatLiteral(fact.value),
            confidence: formatConfidence(fact.confidence),
            world_span: formatWorldSpan(asText(fact.world_from), asText(fact.world_to)),
            valid_span: formatWorldSpan(asText(fact.valid_from), asText(fact.valid_to)),
            asserted_by: asText(fact.asserted_by),
            sources: parseSources(fact.sources, episodes),
          };
          const bucket = byPred.get(pred);
          if (bucket) {
            bucket.push(row);
          } else {
            byPred.set(pred, [row]);
          }
          rows.push(row);
        }
        const predicate_groups: PredicateGroup[] = Array.from(byPred.entries())
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([predicate, facts]) => ({ predicate, facts }));
        timeline = {
          ok: true,
          data: {
            truncated: tl.truncated === true,
            predicate_groups,
            timeline: rows,
          },
        };
      } else {
        timeline = toPanelResult<EntityTimelineData>(tlRes);
      }

      const neighbors: PanelResult<EntityNeighborsData> =
        nbRes.status === "fulfilled"
          ? {
              ok: true,
              data: {
                truncated: nbRes.value.truncated === true,
                neighbors: asArray(nbRes.value.neighbors).map((itemRaw) => {
                  const item = asObj(itemRaw);
                  const node = asObj(item.node);
                  const edge = asObj(item.edge);
                  const nId = asText(node.id);
                  const nKind = asText(node.kind);
                  const nExt = asText(node.external_id);
                  const nDisp = asText(node.display_label);
                  return {
                    direction: asText(item.direction),
                    edge_kind: asText(edge.kind),
                    edge_state: asText(edge.state),
                    weight: formatConfidence(edge.weight),
                    node_kind: nKind,
                    node_label: nDisp || nExt || nId,
                    target: resolveNodeTarget(nKind, nId, nExt),
                    visibility: asText(node.visibility),
                  };
                }),
              },
            }
          : toPanelResult<EntityNeighborsData>(nbRes);

      return {
        id: canonicalId,
        external_id: asText(ent.external_id),
        label: displayEntityLabel(ent),
        class: asText(ent.class),
        class_ancestry: asArray(v.class_ancestry).filter((c): c is string => typeof c === "string"),
        aliases: asArray(ent.aliases)
          .map((a) => asText(asObj(a).name))
          .filter((a) => a.length > 0),
        keys: asArray(ent.keys)
          .map((k) => asText(asObj(k).name))
          .filter((k) => k.length > 0),
        visibility: asText(ent.visibility),
        team_id: asText(ent.team_id),
        asserted_by: asText(ent.asserted_by),
        asserted_by_kind: asText(ent.asserted_by_kind),
        created_at: asText(ent.created_at),
        resolved_from: asText(v.resolved_from),
        timeline,
        neighbors,
      };
    },
  });
}

/** Review queue query for `/kg/review`: fetches queue and draft ontology independently. */
export function kgReviewQuery() {
  return queryOptions({
    queryKey: kgKeys.review(),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal, client }): Promise<ReviewPanelsData> => {
      const [queueRes, ontRes] = await Promise.allSettled([
        callTool<Record<string, unknown>>("kg_review_queue", { limit: REVIEW_QUEUE_LIMIT }, signal),
        callTool<Record<string, unknown>>(
          "kg_ontology_get",
          { include_drafts: true, include_retired: false },
          signal,
        ),
      ]);
      rethrowIfUnauthorized(queueRes, ontRes);

      let queue: PanelResult<ReviewData>;
      if (queueRes.status === "fulfilled") {
        const v = queueRes.value;
        const rawFacts = asArray(v.proposed_facts);
        const epIds: string[] = [];
        const nodeIds: string[] = [];
        for (const fRaw of rawFacts) {
          const f = asObj(fRaw);
          const subj = asText(f.subject_id);
          const obj = asText(f.object_id);
          if (subj) nodeIds.push(subj);
          if (obj) nodeIds.push(obj);
          for (const srcRaw of asArray(f.sources)) {
            const ep = asText(asObj(srcRaw).episode_id);
            if (ep) epIds.push(ep);
          }
        }
        const [episodes, factNodes] = await Promise.all([
          resolveNodes(epIds, MAX_ENTITY_EPISODE_LOOKUPS, signal, client),
          resolveNodes(nodeIds, MAX_REVIEW_NODE_LOOKUPS, signal, client),
        ]);

        const proposed_facts: ProposedFactRow[] = rawFacts.map((fRaw) => {
          const f = asObj(fRaw);
          const subjectId = asText(f.subject_id);
          const objectId = asText(f.object_id);
          return {
            id: asText(f.id),
            kind: asText(f.kind),
            subject_id: subjectId,
            subject_label: nodeDisplayLabel(subjectId, factNodes),
            predicate: asText(f.predicate),
            object_id: objectId,
            object_label: objectId ? nodeDisplayLabel(objectId, factNodes) : "",
            literal_value: formatLiteral(f.value),
            confidence: formatConfidence(f.confidence),
            world_span: formatWorldSpan(asText(f.world_from), asText(f.world_to)),
            asserted_by: asText(f.asserted_by),
            sources: parseSources(f.sources, episodes),
          };
        });

        const proposed_merges: ProposedMergeRow[] = asArray(v.proposed_merges).map((mRaw) => {
          const m = asObj(mRaw);
          const srcId = asText(m.src_id);
          const srcL = asText(m.src_label);
          const srcExt = asText(m.src_external_id);
          const dstId = asText(m.dst_id);
          const dstL = asText(m.dst_label);
          const dstExt = asText(m.dst_external_id);
          return {
            edge_id: asText(m.edge_id),
            src_id: srcId,
            src_label: srcL || srcExt || srcId,
            src_external_id: srcExt,
            dst_id: dstId,
            dst_label: dstL || dstExt || dstId,
            dst_external_id: dstExt,
            score: formatScore(m.score),
            asserted_by: asText(m.asserted_by),
            valid_from: asText(m.valid_from),
            details: clipText(prettyRedacted(m.details), 240),
          };
        });

        const proposed_contradictions: ProposedContradictionRow[] = asArray(
          v.proposed_contradictions,
        ).map((cRaw) => {
          const c = asObj(cRaw);
          return {
            edge_id: asText(c.edge_id),
            src_id: asText(c.src_id),
            src_external_id: asText(c.src_external_id) || asText(c.src_id),
            dst_id: asText(c.dst_id),
            dst_external_id: asText(c.dst_external_id) || asText(c.dst_id),
            asserted_by: asText(c.asserted_by),
            valid_from: asText(c.valid_from),
            details: clipText(prettyRedacted(c.details), 240),
          };
        });

        queue = {
          ok: true,
          data: {
            proposed_facts,
            proposed_facts_label: boundedCount(proposed_facts.length, REVIEW_QUEUE_LIMIT),
            proposed_merges,
            proposed_merges_label: boundedCount(proposed_merges.length, REVIEW_QUEUE_LIMIT),
            proposed_contradictions,
            proposed_contradictions_label: boundedCount(
              proposed_contradictions.length,
              REVIEW_QUEUE_LIMIT,
            ),
          },
        };
      } else {
        queue = toPanelResult<ReviewData>(queueRes);
      }

      const drafts: PanelResult<DraftOntologyData> =
        ontRes.status === "fulfilled"
          ? {
              ok: true,
              data: {
                classes: parseClasses(ontRes.value).filter((c) => c.state === "draft"),
                predicates: parsePredicates(ontRes.value).filter((p) => p.state === "draft"),
              },
            }
          : toPanelResult<DraftOntologyData>(ontRes);

      return { queue, drafts };
    },
  });
}

/** Shortest-path query (`kg_path`) for `/kg/graph?mode=path`. */
export function kgPathQuery(search: KgGraphSearch) {
  return queryOptions({
    queryKey: kgKeys.graphPath(search),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal, client }): Promise<PathView> => {
      const args: Record<string, unknown> = {
        from: search.from ?? "",
        to: search.to ?? "",
        max_hops: search.max_hops ?? 4,
        include_proposed: Boolean(search.include_proposed),
      };
      const preds = splitCsv(search.predicate);
      if (preds) args.predicates = preds;
      if (search.world_at) args.world_at = search.world_at;
      if (search.as_of) args.as_of = search.as_of;

      const v = await callTool<Record<string, unknown>>("kg_path", args, signal);
      const rawPath = asArray(v.path);
      const epIds: string[] = [];
      for (const hopRaw of rawPath) {
        for (const evRaw of asArray(asObj(hopRaw).evidence)) {
          const ep = asText(asObj(evRaw).episode_id);
          if (ep) epIds.push(ep);
        }
      }
      const episodes = await resolveNodes(epIds, MAX_ENTITY_EPISODE_LOOKUPS, signal, client);

      const fromObj = asObj(v.from);
      const toObj = asObj(v.to);
      const fromId = asText(fromObj.id);
      const fromLabel = displayEntityLabel(fromObj);
      const toId = asText(toObj.id);
      const toLabel = displayEntityLabel(toObj);
      const path = rawPath.map((h) => parsePathHop(h, episodes));
      const svg = layoutPathSvg(fromId, fromLabel, path);

      return {
        found: v.found === true,
        from_id: fromId,
        from_label: fromLabel,
        to_id: toId,
        to_label: toLabel,
        hops: asInt(v.hops),
        truncated: v.truncated === true,
        path,
        svg,
      };
    },
  });
}

/** Bounded neighbourhood query (`graph_traverse`) for `/kg/graph?mode=khop`. */
export function kgKHopQuery(search: KgGraphSearch) {
  return queryOptions({
    queryKey: kgKeys.graphKHop(search),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }): Promise<KHopView> => {
      const seeds = splitCsv(search.seed) ?? [];
      const seedSet = new Set(seeds);
      const args: Record<string, unknown> = {
        seed_ids: seeds,
        max_hops: search.max_hops ?? 2,
        direction: search.direction ?? "both",
        max_nodes: search.max_nodes ?? 50,
        max_edges: search.max_edges ?? 120,
        include_proposed: Boolean(search.include_proposed),
      };
      const edgeKinds = splitCsv(search.edge_kind);
      if (edgeKinds) args.edge_kinds = edgeKinds;
      const nodeKinds = splitCsv(search.node_kind);
      if (nodeKinds) args.node_kinds = nodeKinds;
      if (search.as_of) args.as_of = search.as_of;

      const v = await callTool<Record<string, unknown>>("graph_traverse", args, signal);
      const nodes: GraphNodeView[] = asArray(v.nodes).map((nRaw) => {
        const n = asObj(nRaw);
        const id = asText(n.id);
        const kind = asText(n.kind);
        const ext = asText(n.external_id);
        const disp = asText(n.display_label);
        return {
          id,
          kind,
          external_id: ext,
          label: disp || ext || id,
          visibility: asText(n.visibility),
          target: resolveNodeTarget(kind, id, ext),
        };
      });

      const byId = new Map<string, GraphNodeView>();
      for (const n of nodes) byId.set(n.id, n);

      const edges: GraphEdgeView[] = asArray(v.edges).map((eRaw) => {
        const e = asObj(eRaw);
        const srcId = asText(e.src_id);
        const dstId = asText(e.dst_id);
        const srcNode = byId.get(srcId);
        const dstNode = byId.get(dstId);
        return {
          src_id: srcId,
          src_label: srcNode ? srcNode.label : srcId,
          src_target: srcNode
            ? srcNode.target
            : safeSegment(srcId)
              ? { kind: "graph_khop", seed: srcId }
              : { kind: "none" },
          kind: asText(e.kind),
          dst_id: dstId,
          dst_label: dstNode ? dstNode.label : dstId,
          dst_target: dstNode
            ? dstNode.target
            : safeSegment(dstId)
              ? { kind: "graph_khop", seed: dstId }
              : { kind: "none" },
          state: asText(e.state),
          weight: formatConfidence(e.weight),
        };
      });

      const svg = layoutKHopSvg(nodes, edges, seedSet);
      return {
        nodes,
        edges,
        hops_completed: asInt(v.hops_completed),
        visited_edges: asInt(v.visited_edges),
        truncated: v.truncated === true,
        truncation_reason: asText(v.truncation_reason),
        svg,
      };
    },
  });
}

// ---------------------------------------------------------------------------
// Governed mutations (explicit user click ONLY — never on mount/render)
// ---------------------------------------------------------------------------

export function reviewKgFactAction(params: {
  fact_id: string;
  decision: "accept" | "reject";
  reason?: string;
}): Promise<Record<string, unknown>> {
  const args: Record<string, unknown> = {
    fact_id: params.fact_id,
    decision: params.decision,
  };
  const reason = params.reason?.trim();
  if (reason) args.reason = reason;
  return callTool<Record<string, unknown>>("kg_fact_review", args);
}

export function mergeKgEntitiesAction(params: {
  survivor: string;
  merged: string;
}): Promise<Record<string, unknown>> {
  return callTool<Record<string, unknown>>("kg_entity_merge", {
    survivor: params.survivor.trim(),
    merged: params.merged.trim(),
  });
}

export function publishKgOntologyAction(params: {
  kind: "class" | "predicate";
  name: string;
}): Promise<Record<string, unknown>> {
  return callTool<Record<string, unknown>>("kg_ontology_publish", {
    kind: params.kind,
    name: params.name.trim(),
  });
}
