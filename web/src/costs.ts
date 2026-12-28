/**
 * Read-only cost ledger rollup queries, search-param validation, and exact
 * micro-USD formatting matching `crates/ua-cost/src/usage.rs::format_microusd`.
 */
import { queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";
import { asText } from "./runs";

export const COST_GROUP_BYS = [
  "org",
  "agent",
  "task",
  "session",
  "run",
  "provider",
  "model",
  "billing",
] as const;
export type CostGroupBy = (typeof COST_GROUP_BYS)[number];

export interface CostsSearch {
  group_by?: CostGroupBy;
  since?: string;
  until?: string;
}

export interface CostGroupRaw {
  key?: string | null;
  agent_label?: string | null;
  events?: number | string | null;
  runs?: number | string | null;
  priced_microusd?: number | string | null;
  unknown_cost_runs?: number | string | null;
  incomplete_runs?: number | string | null;
  cost_complete?: boolean | null;
  input_tokens?: number | string | null;
  output_tokens?: number | string | null;
  cache_read_tokens?: number | string | null;
  cache_write_tokens?: number | string | null;
  reasoning_tokens?: number | string | null;
}

export interface CostRollupResponse {
  org_id?: string | null;
  scope?: string | null;
  since?: string | null;
  until?: string | null;
  totals?: CostGroupRaw | null;
  groups?: CostGroupRaw[];
}

const MICROUSD_PER_USD = 1_000_000n;

function cleanText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const trimmed = String(v).trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function toBigIntMicroUsd(microusd: number | bigint | string | null | undefined): bigint {
  if (typeof microusd === "bigint") return microusd;
  if (typeof microusd === "number") {
    return Number.isFinite(microusd) ? BigInt(Math.trunc(microusd)) : 0n;
  }
  if (typeof microusd === "string") {
    const trimmed = microusd.trim();
    if (/^-?\d+$/.test(trimmed)) return BigInt(trimmed);
  }
  return 0n;
}

/**
 * Format integer micro-USD as an exact decimal string without `$`, matching
 * `ua_cost::microusd_decimal_string` byte-for-byte:
 * `0 -> "0.00"`, `12_500 -> "0.0125"`, `5_000_000 -> "5.00"`, `1 -> "0.000001"`.
 */
export function microusdDecimalString(microusd: number | bigint | string | null | undefined): string {
  const value = toBigIntMicroUsd(microusd);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const dollars = abs / MICROUSD_PER_USD;
  const rem = abs % MICROUSD_PER_USD;
  const frac = rem.toString().padStart(6, "0");
  const trimmed = frac.replace(/0+$/, "");
  const shown = trimmed.length < 2 ? frac.slice(0, 2) : trimmed;
  return `${negative ? "-" : ""}${dollars.toString()}.${shown}`;
}

/**
 * Format integer micro-USD with a leading `$` (or `-$` for negative values),
 * matching `ua_cost::format_microusd` byte-for-byte.
 */
export function formatMicroUsd(microusd: number | bigint | string | null | undefined): string {
  const value = toBigIntMicroUsd(microusd);
  if (value < 0n) {
    return `-$${microusdDecimalString(-value)}`;
  }
  return `$${microusdDecimalString(value)}`;
}

/** Match `encode_query_val` in `crates/ua-server/src/ui/costs.rs`. */
export function encodeQueryVal(s: string): string {
  return encodeURIComponent(s).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`,
  );
}

/** Parse and normalize Costs URL search params (`group_by` defaults to `"org"`). */
export function parseCostsSearch(raw: Record<string, unknown>): CostsSearch {
  const rawGroupBy = cleanText(raw.group_by);
  const group_by: CostGroupBy = COST_GROUP_BYS.find((g) => g === rawGroupBy) ?? "org";
  const since = cleanText(raw.since);
  const until = cleanText(raw.until);
  const out: CostsSearch = { group_by };
  if (since) out.since = since;
  if (until) out.until = until;
  return out;
}

export function validateCostsSearch(raw: Record<string, unknown>): CostsSearch {
  const parsed = parseCostsSearch(raw);
  return {
    group_by: parsed.group_by,
    since: parsed.since,
    until: parsed.until,
  };
}

export function effectiveCostGroupBy(search: CostsSearch): CostGroupBy {
  return search.group_by ?? "org";
}

export function costsApiHref(search: CostsSearch): string {
  const groupBy = effectiveCostGroupBy(search);
  let href = `/api/costs?group_by=${encodeQueryVal(groupBy)}`;
  if (search.since) href += `&since=${encodeQueryVal(search.since)}`;
  if (search.until) href += `&until=${encodeQueryVal(search.until)}`;
  return href;
}

export function costRollupArgs(search: CostsSearch): Record<string, unknown> {
  const args: Record<string, unknown> = { group_by: effectiveCostGroupBy(search) };
  if (search.since) args.since = search.since;
  if (search.until) args.until = search.until;
  return args;
}

/** Format a group's display label matching `CostGroupRow::from_value` in `ui/costs.rs`. */
export function costGroupLabel(row: CostGroupRaw): string {
  const key = asText(row.key);
  const agentLabel = asText(row.agent_label);
  if (agentLabel && agentLabel !== key) return `${agentLabel} (${key})`;
  if (!key) return "(none)";
  return key;
}

export const costKeys = {
  rollup: (search: CostsSearch) =>
    ["costs", "rollup", effectiveCostGroupBy(search), search.since ?? "", search.until ?? ""] as const,
};

export function costRollupQuery(search: CostsSearch) {
  return queryOptions({
    queryKey: costKeys.rollup(search),
    queryFn: ({ signal }) =>
      callTool<CostRollupResponse>("cost_rollup", costRollupArgs(search), signal),
  });
}
