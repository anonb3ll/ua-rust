/** Run receipts queries, URL filter validation, and secret-key redaction through `run_list` / `run_get`. */
import { queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";

/** Number of newest runs fetched per page. */
export const RUN_PAGE_SIZE = 200;

/** Maximum accepted run id length before issuing `run_get`. */
export const MAX_RUN_ID = 128;

/** Supported run kind filters; empty means every kind. */
export const RUN_KINDS = ["", "dispatch", "session", "workflow", "node"] as const;
export type RunKindFilter = (typeof RUN_KINDS)[number];
export type RunKind = Exclude<RunKindFilter, "">;

/** Matches `SECRET_HINTS` in `crates/ua-server/src/ui/mod.rs`. */
export const SECRET_HINTS = [
  "token",
  "secret",
  "password",
  "passwd",
  "api_key",
  "apikey",
  "authorization",
  "cookie",
] as const;

export interface RunLinkRef {
  kind?: string;
  id?: string;
  uri?: string;
}

export interface RunLinks {
  self?: RunLinkRef | null;
  task?: RunLinkRef | null;
  delegation?: RunLinkRef | null;
  dispatch_run?: RunLinkRef | null;
  evidence?: unknown[];
}

export interface RunRow {
  run_id: string;
  kind: string;
  task_id?: number | string | null;
  agent?: string | null;
  status?: string | null;
  outcome?: string | null;
  harness?: string | null;
  attempt?: number | string | null;
  fence?: number | string | null;
  task_run_index?: number | null;
  task_run_count?: number | null;
  review_on_finish?: boolean | null;
  reviewer_label?: string | null;
  evidence_ref?: string | null;
  failure_reason?: string | null;
  termination_outcome?: string | null;
  started_at?: string | null;
  ended_at?: string | null;
  lease_expires_at?: string | null;
  abandoned?: boolean | number | null;
  abandon_reason?: string | null;
  delegation_id?: number | string | null;
  links?: RunLinks | null;
  [key: string]: unknown;
}

export interface RunListResponse {
  runs: RunRow[];
  count?: number;
  truncated?: boolean | number;
  next_cursor?: string | null;
  limit?: number;
  kinds?: string[];
}

export interface RunGetResponse {
  run: RunRow;
}

export interface NodeItemReceipt {
  status?: string | null;
  reason?: string | null;
  text?: string | null;
  exit_code?: number | null;
  backend_status?: string | null;
  files_modified?: unknown;
  truncated?: boolean | number | null;
  started_at?: string | null;
  finished_at?: string | null;
  recorded_at?: string | null;
  node?: string | null;
  [key: string]: unknown;
}

export interface NodeItemDetail {
  item_id: string;
  node?: string | null;
  agent?: string | null;
  backend?: string | null;
  status?: string | null;
  receipt?: NodeItemReceipt | null;
  [key: string]: unknown;
}

export interface NodeItemGetResponse {
  item: NodeItemDetail;
}

export interface NodeReceiptSummary {
  hasReceipt: boolean;
  inProgress: boolean;
  status: string;
  text: string;
  previewText: string;
  hasAnswer: boolean;
  isLong: boolean;
  truncated: boolean;
  reachedCharLimit: boolean;
  exitCode: number | null;
  filesModified: string[];
  filesChangedCount: number;
  reason: string | null;
}

/** Matches `node_queue::valid_item_id` in `crates/ua-tools/src/families/node_queue/mod.rs`. */
const NODE_ITEM_ID_RE = /^nd-[0-9a-f]{16}$/;
const NODE_EVIDENCE_REF_RE = /^node:[^:\s]+:(nd-[0-9a-f]{16})$/;

/** Collapse threshold for long receipt answers in review and run detail views. */
export const ANSWER_COLLAPSE_CHARS = 600;
export const ANSWER_COLLAPSE_LINES = 10;

/** Maximum characters stored for a node receipt answer (`node_queue::receipt::bounded`). */
export const NODE_RECEIPT_ANSWER_LIMIT = 8000;

export function isValidNodeItemId(value: unknown): value is string {
  return typeof value === "string" && NODE_ITEM_ID_RE.test(value.trim());
}

/** Extract the node item id from a `node:<node>:<item_id>` evidence reference. */
export function parseNodeItemIdFromEvidenceRef(evidenceRef: unknown): string | null {
  if (typeof evidenceRef !== "string") return null;
  const match = NODE_EVIDENCE_REF_RE.exec(evidenceRef.trim());
  return match ? match[1]! : null;
}

/** Resolve the node item id for a `run_get` row, if backed by a node queue item. */
export function resolveNodeItemIdForRun(run: Pick<RunRow, "kind" | "run_id" | "evidence_ref">): string | null {
  const fromRef = parseNodeItemIdFromEvidenceRef(run.evidence_ref);
  if (fromRef) return fromRef;
  if (run.kind === "node" && isValidNodeItemId(run.run_id)) {
    return run.run_id.trim();
  }
  return null;
}

/** Normalize a `node_items(item_id=...)` response into safe display fields. */
export function summarizeNodeReceipt(
  item: NodeItemDetail | null | undefined,
  fallbackRunStatus?: string | null,
): NodeReceiptSummary {
  const itemStatus = asText(item?.status).trim();
  const receipt = item?.receipt && typeof item.receipt === "object" ? item.receipt : null;
  const inProgress = !receipt && (itemStatus === "queued" || itemStatus === "claimed");
  const status = asText(receipt?.status).trim() || itemStatus || asText(fallbackRunStatus).trim();
  const rawText = typeof receipt?.text === "string" ? receipt.text : "";
  const hasAnswer = rawText.trim().length > 0;
  const reachedCharLimit = hasAnswer && Array.from(rawText).length === NODE_RECEIPT_ANSWER_LIMIT;
  const lines = rawText.split(/\r?\n/);
  const isLong =
    hasAnswer && (rawText.length > ANSWER_COLLAPSE_CHARS || lines.length > ANSWER_COLLAPSE_LINES);

  let previewText = rawText;
  if (isLong) {
    const clippedByLines = lines.length > ANSWER_COLLAPSE_LINES ? lines.slice(0, ANSWER_COLLAPSE_LINES).join("\n") : rawText;
    const clipped =
      clippedByLines.length > ANSWER_COLLAPSE_CHARS
        ? clippedByLines.slice(0, ANSWER_COLLAPSE_CHARS).trimEnd()
        : clippedByLines.trimEnd();
    previewText = `${clipped}…`;
  }

  const exitCode =
    typeof receipt?.exit_code === "number" && Number.isSafeInteger(receipt.exit_code)
      ? receipt.exit_code
      : null;

  const filesModified = Array.isArray(receipt?.files_modified)
    ? receipt.files_modified.filter((entry): entry is string => typeof entry === "string" && entry.length > 0)
    : [];

  const reason =
    typeof receipt?.reason === "string" && receipt.reason.trim().length > 0 ? receipt.reason.trim() : null;

  return {
    hasReceipt: Boolean(receipt),
    inProgress,
    status,
    text: rawText,
    previewText,
    hasAnswer,
    isLong,
    truncated: isTruthy(receipt?.truncated),
    reachedCharLimit,
    exitCode,
    filesModified,
    filesChangedCount: filesModified.length,
    reason,
  };
}

export interface RunsSearch {
  agent?: string;
  kind?: RunKind;
  status?: string;
}

export interface DetailField {
  key: string;
  value: string;
  pre: boolean;
}

const VALID_KINDS: readonly RunKind[] = ["dispatch", "session", "workflow", "node"];

function cleanText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const trimmed = String(v).trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Parse and sanitize Runs URL search parameters; unknown `kind` is dropped silently. */
export function parseRunsSearch(raw: Record<string, unknown>): RunsSearch {
  const agent = cleanText(raw.agent);
  const rawKind = cleanText(raw.kind);
  const kind = VALID_KINDS.find((k) => k === rawKind);
  const status = cleanText(raw.status);
  const out: RunsSearch = {};
  if (agent) out.agent = agent;
  if (kind) out.kind = kind;
  if (status) out.status = status;
  return out;
}

/**
 * TanStack Router `validateSearch` adapter: returns explicit `undefined` keys so
 * invalid raw search params (like an unknown `kind`) are cleared from match state.
 */
export function validateRunsSearch(raw: Record<string, unknown>): RunsSearch {
  const parsed = parseRunsSearch(raw);
  return {
    agent: parsed.agent,
    kind: parsed.kind,
    status: parsed.status,
  };
}

/** Reject empty or >128-char ids without calling `run_get`. */
export function isValidRunId(id: string): boolean {
  const trimmed = id.trim();
  return trimmed.length > 0 && trimmed.length <= MAX_RUN_ID;
}

/** Coerce JSON booleans and SQLite 0/1 ints to boolean. */
export function isTruthy(v: unknown): boolean {
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  return false;
}

/** Render a scalar JSON field as text, or empty string when absent. */
export function asText(v: unknown): string {
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  return "";
}

/** Parse a positive integer task id from a JSON number or numeric string. */
export function parseTaskId(v: unknown): number | null {
  if (typeof v === "number") {
    return Number.isSafeInteger(v) && v > 0 ? v : null;
  }
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (!/^[1-9]\d*$/.test(trimmed)) return null;
    const n = Number(trimmed);
    return Number.isSafeInteger(n) && n > 0 ? n : null;
  }
  return null;
}

/** Distinct task-level rework label (`run X of Y`), separate from per-run `attempt`. */
export function formatTaskRunCount(
  index: number | null | undefined,
  count: number | null | undefined,
): string | null {
  if (
    typeof index === "number" &&
    typeof count === "number" &&
    Number.isInteger(index) &&
    Number.isInteger(count) &&
    index >= 1 &&
    count >= 1
  ) {
    return `run ${index} of ${count}`;
  }
  return null;
}

/** ASCII case-insensitive substring check matching `ui/mod.rs:333-348`. */
export function isSecretKey(key: string): boolean {
  const lower = key.replace(/[A-Z]/g, (c) => c.toLowerCase());
  return SECRET_HINTS.some((hint) => lower.includes(hint));
}

/** Replace values under secret-shaped keys with `"[redacted]"` at any depth. */
export function redactValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redactValue);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isSecretKey(k) ? "[redacted]" : redactValue(v);
    }
    return out;
  }
  return value;
}

/**
 * Format every top-level key of a record except `excludeKeys` (default `["links"]`),
 * sorted alphabetically, with recursive secret-key redaction and `<pre>` formatting
 * for multiline or object/array JSON values.
 */
export function formatDetailFields(
  record: Record<string, unknown>,
  excludeKeys: readonly string[] = ["links"],
): DetailField[] {
  const excluded = new Set(excludeKeys);
  const keys = Object.keys(record)
    .filter((k) => !excluded.has(k))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return keys.map((key) => {
    const raw = record[key];
    if (isSecretKey(key)) {
      return { key, value: "[redacted]", pre: false };
    }
    if (raw === null || raw === undefined) {
      return { key, value: "", pre: false };
    }
    if (typeof raw === "string") {
      return { key, value: raw, pre: raw.includes("\n") };
    }
    if (typeof raw === "object") {
      const redacted = redactValue(raw);
      return { key, value: JSON.stringify(redacted, null, 2), pre: true };
    }
    return { key, value: String(raw), pre: false };
  });
}

export function runListArgs(search: Pick<RunsSearch, "agent" | "kind">): Record<string, unknown> {
  const args: Record<string, unknown> = { limit: RUN_PAGE_SIZE };
  if (search.agent) args.agent = search.agent;
  if (search.kind) args.kind = search.kind;
  return args;
}

export const runKeys = {
  all: ["runs"] as const,
  list: (agent?: string, kind?: string) => ["runs", "list", agent ?? "", kind ?? ""] as const,
  detail: (runId: string) => ["runs", "detail", runId] as const,
  nodeItem: (itemId: string) => ["runs", "nodeItem", itemId] as const,
};

export function runListQuery(agent?: string, kind?: RunKind) {
  return queryOptions({
    queryKey: runKeys.list(agent, kind),
    queryFn: ({ signal }) => callTool<RunListResponse>("run_list", runListArgs({ agent, kind }), signal),
  });
}

export function runDetailQuery(runId: string) {
  const trimmed = runId.trim();
  return queryOptions({
    queryKey: runKeys.detail(trimmed),
    queryFn: ({ signal }) => callTool<RunGetResponse>("run_get", { run_id: trimmed }, signal),
  });
}

export function nodeItemQuery(itemId: string) {
  const trimmed = itemId.trim();
  return queryOptions({
    queryKey: runKeys.nodeItem(trimmed),
    queryFn: ({ signal }) => callTool<NodeItemGetResponse>("node_items", { item_id: trimmed }, signal),
    retry: false,
  });
}
