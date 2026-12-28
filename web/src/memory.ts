/** Read-only memory queries, URL search validation, and evidence link parsing. */
import { queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";
import { asText } from "./runs";

/** Matches the `limit: 50` cap in `crates/ua-server/src/ui/memory.rs`. */
export const MEMORY_LIST_LIMIT = 50;

export interface MemorySearch {
  q?: string;
  tag?: string;
}

export interface MemoryRow {
  id: string;
  title: string;
  snippet: string;
  tags: string[];
  author: string;
  updated_at: string;
}

export interface MemoryEvidenceLink {
  raw: string;
  computationId: string | null;
}

export interface MemoryNote {
  id: string;
  title: string;
  tags: string[];
  author: string;
  updated_at: string;
  created_at: string;
  revision: string;
  source_host: string;
  superseded_by: string;
  content: string;
  evidence: MemoryEvidenceLink[];
}

interface RawMemoryRecord {
  id?: unknown;
  title?: unknown;
  snippet?: unknown;
  tags?: unknown;
  author?: unknown;
  updated_at?: unknown;
  created_at?: unknown;
  revision?: unknown;
  source_host?: unknown;
  superseded_by?: unknown;
  content?: unknown;
  evidence?: unknown;
}

interface MemorySearchApiResponse {
  results?: RawMemoryRecord[];
}

interface MemoryListApiResponse {
  items?: RawMemoryRecord[];
}

function cleanText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const trimmed = String(v).trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Parse and normalize Memory URL search params (`?q=&tag=`). */
export function parseMemorySearch(raw: Record<string, unknown>): MemorySearch {
  const q = cleanText(raw.q);
  const tag = cleanText(raw.tag);
  const out: MemorySearch = {};
  if (q) out.q = q;
  if (tag) out.tag = tag;
  return out;
}

export function validateMemorySearch(raw: Record<string, unknown>): MemorySearch {
  const parsed = parseMemorySearch(raw);
  return {
    q: parsed.q,
    tag: parsed.tag,
  };
}

function parseTags(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is string => typeof item === "string" && item.length > 0);
}

export function parseEvidenceLinks(raw: unknown): MemoryEvidenceLink[] {
  if (!Array.isArray(raw)) return [];
  const out: MemoryEvidenceLink[] = [];
  for (const item of raw) {
    if (typeof item !== "string" || item.length === 0) continue;
    const prefix = "computation:";
    const computationId =
      item.startsWith(prefix) && item.length > prefix.length ? item.slice(prefix.length) : null;
    out.push({ raw: item, computationId });
  }
  return out;
}

function toMemoryRow(raw: RawMemoryRecord): MemoryRow {
  return {
    id: asText(raw.id),
    title: asText(raw.title),
    snippet: asText(raw.snippet),
    tags: parseTags(raw.tags),
    author: asText(raw.author),
    updated_at: asText(raw.updated_at),
  };
}

function toMemoryNote(raw: RawMemoryRecord): MemoryNote {
  return {
    id: asText(raw.id),
    title: asText(raw.title),
    tags: parseTags(raw.tags),
    author: asText(raw.author),
    updated_at: asText(raw.updated_at),
    created_at: asText(raw.created_at),
    revision: asText(raw.revision),
    source_host: asText(raw.source_host),
    superseded_by: asText(raw.superseded_by),
    content: asText(raw.content),
    evidence: parseEvidenceLinks(raw.evidence),
  };
}

export const memoryKeys = {
  all: ["memory"] as const,
  list: (q?: string, tag?: string) => ["memory", "list", q ?? "", tag ?? ""] as const,
  note: (id: string) => ["memory", "note", id] as const,
};

/**
 * List or search memory notes:
 * - non-empty `q`: calls `memory_search({ query, limit: 50, tags?: [tag] })` and reads `results`
 * - empty `q`: calls `memory_list({ limit: 50, tag? })` and reads `items`
 */
export function memoryListQuery(search: MemorySearch) {
  return queryOptions({
    queryKey: memoryKeys.list(search.q, search.tag),
    queryFn: async ({ signal }): Promise<{ mode: "Search results" | "Recent notes"; notes: MemoryRow[] }> => {
      if (search.q) {
        const args: Record<string, unknown> = { query: search.q, limit: MEMORY_LIST_LIMIT };
        if (search.tag) args.tags = [search.tag];
        const resp = await callTool<MemorySearchApiResponse>("memory_search", args, signal);
        const rows = Array.isArray(resp.results) ? resp.results.map(toMemoryRow) : [];
        return { mode: "Search results", notes: rows };
      }
      const args: Record<string, unknown> = { limit: MEMORY_LIST_LIMIT };
      if (search.tag) args.tag = search.tag;
      const resp = await callTool<MemoryListApiResponse>("memory_list", args, signal);
      const rows = Array.isArray(resp.items) ? resp.items.map(toMemoryRow) : [];
      return { mode: "Recent notes", notes: rows };
    },
  });
}

/**
 * Read one memory note. Always passes `count_access: false` so viewing in the
 * Control Center never mutates access counters.
 */
export function memoryNoteQuery(id: string) {
  const trimmed = id.trim();
  return queryOptions({
    queryKey: memoryKeys.note(trimmed),
    queryFn: async ({ signal }): Promise<MemoryNote> => {
      const resp = await callTool<RawMemoryRecord>(
        "memory_get",
        { id: trimmed, count_access: false },
        signal,
      );
      return toMemoryNote(resp);
    },
  });
}
