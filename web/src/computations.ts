/**
 * Attested computations queries, URL search validation, fail-closed display
 * gate, and explicit verification action.
 *
 * Display gate (fail-closed):
 * - `verified` -> attested value & rows shown
 * - `stale`    -> flagged/dimmed value & rows shown with warning + Verify now
 * - `pending`  -> headline value & rows WITHHELD + Verify now
 * - `failed` (or any unknown status) -> refusal banner with mismatch_code,
 *   receipt_ulid, verdict_id; value & rows NEVER rendered.
 */
import { queryOptions } from "@tanstack/react-query";
import { ApiError, callTool } from "./api";
import { asText, redactValue } from "./runs";

/** Matches `MAX_LIST_CARDS` in `crates/ua-server/src/ui/computations.rs`. */
export const MAX_COMPUTATION_CARDS = 25;

export interface ComputationsSearch {
  metric?: string;
}

export interface ComputationCard {
  id: string;
  receipt_ulid: string;
  metric: string;
  semantic_model: string;
  short_version: string;
  as_of: string;
  status: string;
  stale_after: string;
  warning: string;
  verdict_id: string;
  mismatch_code: string;
  /** Populated ONLY when `status` is `"verified"` or `"stale"`. */
  headline_value: string;
  /** Set when `computation_get` failed to load the attested value for a `verified`/`stale` card. */
  value_load_error?: string;
  point_in_time: string;
  scope_mode: string;
}

export interface VerdictRow {
  verdict_id: string;
  status: string;
  mismatch_code: string;
  attested_at: string;
  attester_version: string;
}

export interface ComputationDetail {
  card: ComputationCard;
  semantic_model_version: string;
  computation_sha256: string;
  compiled_sql_sha256: string;
  params_digest: string;
  result_commitment: string;
  watermark: string;
  created_at: string;
  /** Populated ONLY when `card.status` is `"verified"` or `"stale"`. */
  rows_pretty: string;
  verdicts: VerdictRow[];
}

interface RawVerdict {
  verdict_id?: unknown;
  status?: unknown;
  mismatch_code?: unknown;
  attested_at?: unknown;
  attester_version?: unknown;
}

interface RawComputationListItem {
  computation_id?: unknown;
  receipt_ulid?: unknown;
  metric?: unknown;
  semantic_model?: unknown;
  semantic_model_version?: unknown;
  as_of?: unknown;
  attestation_status?: unknown;
  stale_after?: unknown;
  warning?: unknown;
  latest_verdict_id?: unknown;
  mismatch_code?: unknown;
  point_in_time?: unknown;
  scope_mode?: unknown;
}

interface RawComputationDetail extends RawComputationListItem {
  computation_sha256?: unknown;
  compiled_sql_sha256?: unknown;
  params_digest?: unknown;
  result_commitment?: unknown;
  watermark?: unknown;
  created_at?: unknown;
  latest_verdict?: RawVerdict | null;
  rows?: unknown;
  verdicts?: RawVerdict[];
}

interface ComputationListApiResponse {
  computations?: RawComputationListItem[];
}

export interface ComputationVerifyResponse {
  status?: string;
  verdict_id?: string;
  mismatch_code?: string;
}

function cleanText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const trimmed = String(v).trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function parseComputationsSearch(raw: Record<string, unknown>): ComputationsSearch {
  const metric = cleanText(raw.metric);
  return metric ? { metric } : {};
}

export function validateComputationsSearch(raw: Record<string, unknown>): ComputationsSearch {
  const parsed = parseComputationsSearch(raw);
  return { metric: parsed.metric };
}

export function shortHash(s: string): string {
  return Array.from(s).slice(0, 12).join("");
}

/** Matches `summarize_rows` in `crates/ua-server/src/ui/computations.rs`. */
export function summarizeComputationRows(rows: unknown): string {
  if (!Array.isArray(rows)) return "";
  if (rows.length === 0) return "0 rows";
  const first = rows[0];
  if (rows.length === 1 && first !== null && typeof first === "object") {
    const obj = first as Record<string, unknown>;
    const dims = obj.dimensions;
    const emptyDims =
      dims === undefined ||
      dims === null ||
      (typeof dims === "object" && Object.keys(dims as Record<string, unknown>).length === 0);
    if (emptyDims && "value" in obj) {
      const val = obj.value;
      if (val === null) return "null";
      if (typeof val === "string") return val;
      return String(val);
    }
  }
  return `${rows.length} rows`;
}

export function isAttestedDisplayStatus(status: string): status is "verified" | "stale" {
  return status === "verified" || status === "stale";
}

function prettyJson(value: unknown): string {
  const redacted = redactValue(value ?? null);
  return JSON.stringify(redacted, null, 2) ?? "null";
}

function extractMismatchCode(raw: RawComputationDetail): string {
  const top = asText(raw.mismatch_code);
  if (top) return top;
  if (raw.latest_verdict && typeof raw.latest_verdict === "object") {
    return asText(raw.latest_verdict.mismatch_code);
  }
  return "";
}

function extractVerdictId(raw: RawComputationDetail): string {
  if (raw.latest_verdict && typeof raw.latest_verdict === "object") {
    const id = asText(raw.latest_verdict.verdict_id);
    if (id) return id;
  }
  return asText(raw.latest_verdict_id);
}

export function toComputationDetail(raw: RawComputationDetail): ComputationDetail {
  const status = asText(raw.attestation_status);
  const version = asText(raw.semantic_model_version);
  const allowed = isAttestedDisplayStatus(status);
  const headlineValue = allowed ? summarizeComputationRows(raw.rows) : "";
  const rowsPretty = allowed ? prettyJson(raw.rows ?? null) : "";

  const card: ComputationCard = {
    id: asText(raw.computation_id),
    receipt_ulid: asText(raw.receipt_ulid),
    metric: asText(raw.metric),
    semantic_model: asText(raw.semantic_model),
    short_version: shortHash(version),
    as_of: asText(raw.as_of),
    status,
    stale_after: asText(raw.stale_after),
    warning: asText(raw.warning),
    verdict_id: extractVerdictId(raw),
    mismatch_code: extractMismatchCode(raw),
    headline_value: headlineValue,
    point_in_time: asText(raw.point_in_time),
    scope_mode: asText(raw.scope_mode),
  };

  const verdicts: VerdictRow[] = Array.isArray(raw.verdicts)
    ? raw.verdicts.map((v) => ({
        verdict_id: asText(v.verdict_id),
        status: asText(v.status),
        mismatch_code: asText(v.mismatch_code),
        attested_at: asText(v.attested_at),
        attester_version: asText(v.attester_version),
      }))
    : [];

  return {
    card,
    semantic_model_version: version,
    computation_sha256: asText(raw.computation_sha256),
    compiled_sql_sha256: asText(raw.compiled_sql_sha256),
    params_digest: asText(raw.params_digest),
    result_commitment: asText(raw.result_commitment),
    watermark: prettyJson(raw.watermark ?? null),
    created_at: asText(raw.created_at),
    rows_pretty: rowsPretty,
    verdicts,
  };
}

export const computationKeys = {
  all: ["computations"] as const,
  list: (metric?: string) => ["computations", "list", metric ?? ""] as const,
  detail: (id: string) => ["computations", "detail", id] as const,
};

/**
 * List computations and fetch headline values ONLY for cards whose status is
 * `"verified"` or `"stale"`. Re-checks `attestation_status` on the detail
 * response (fail-closed) and rethrows any HTTP `401` out of `Promise.allSettled`
 * so the app-wide auth cache boundary clears signed-out data (#3387).
 */
export function computationListQuery(metric?: string) {
  return queryOptions({
    queryKey: computationKeys.list(metric),
    queryFn: async ({ signal }): Promise<ComputationCard[]> => {
      const args: Record<string, unknown> = { limit: MAX_COMPUTATION_CARDS };
      if (metric) args.metric = metric;
      const resp = await callTool<ComputationListApiResponse>("computation_list", args, signal);
      const items = Array.isArray(resp.computations) ? resp.computations : [];

      const detailIndexes: number[] = [];
      const detailPromises: Array<Promise<RawComputationDetail>> = [];
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i]!;
        const id = asText(item.computation_id);
        const status = asText(item.attestation_status);
        if (id && isAttestedDisplayStatus(status)) {
          detailIndexes.push(i);
          detailPromises.push(
            callTool<RawComputationDetail>(
              "computation_get",
              { computation_id: id, include_rows: true },
              signal,
            ),
          );
        }
      }

      const settled = await Promise.allSettled(detailPromises);
      for (const res of settled) {
        if (res.status === "rejected" && res.reason instanceof ApiError && res.reason.status === 401) {
          throw res.reason;
        }
      }

      const detailByIndex = new Map<number, PromiseSettledResult<RawComputationDetail>>();
      for (let j = 0; j < detailIndexes.length; j += 1) {
        detailByIndex.set(detailIndexes[j]!, settled[j]!);
      }

      return items.map((item, idx) => {
        const id = asText(item.computation_id);
        let status = asText(item.attestation_status);
        let mismatchCode = asText(item.mismatch_code);
        let verdictId = asText(item.latest_verdict_id);
        let staleAfter = asText(item.stale_after);
        let warning = asText(item.warning);
        let headlineValue = "";
        let valueLoadError: string | undefined;

        const detailRes = detailByIndex.get(idx);
        if (detailRes && detailRes.status === "fulfilled") {
          const detail = detailRes.value;
          const detailStatus =
            detail.attestation_status !== undefined ? asText(detail.attestation_status) : status;
          if (isAttestedDisplayStatus(detailStatus)) {
            status = detailStatus;
            headlineValue = summarizeComputationRows(detail.rows);
            if (detail.stale_after !== undefined) staleAfter = asText(detail.stale_after);
            if (detail.warning !== undefined) warning = asText(detail.warning);
            const dv = extractVerdictId(detail);
            if (dv) verdictId = dv;
          } else {
            // Fail closed: tamper or status transition out of verified/stale hides value.
            status = detailStatus;
            const dm = extractMismatchCode(detail);
            if (dm) mismatchCode = dm;
            const dv = extractVerdictId(detail);
            if (dv) verdictId = dv;
            headlineValue = "";
          }
        } else if (detailRes && detailRes.status === "rejected") {
          const reason = detailRes.reason;
          valueLoadError = reason instanceof Error && reason.message ? reason.message : "request failed";
        }

        return {
          id,
          receipt_ulid: asText(item.receipt_ulid),
          metric: asText(item.metric),
          semantic_model: asText(item.semantic_model),
          short_version: shortHash(asText(item.semantic_model_version)),
          as_of: asText(item.as_of),
          status,
          stale_after: staleAfter,
          warning,
          verdict_id: verdictId,
          mismatch_code: mismatchCode,
          headline_value: headlineValue,
          ...(valueLoadError ? { value_load_error: valueLoadError } : {}),
          point_in_time: asText(item.point_in_time),
          scope_mode: asText(item.scope_mode),
        };
      });
    },
  });
}

export function computationDetailQuery(id: string) {
  const trimmed = id.trim();
  return queryOptions({
    queryKey: computationKeys.detail(trimmed),
    queryFn: async ({ signal }): Promise<ComputationDetail> => {
      const resp = await callTool<RawComputationDetail>(
        "computation_get",
        { computation_id: trimmed, include_rows: true },
        signal,
      );
      return toComputationDetail(resp);
    },
  });
}

/**
 * Explicitly verify a computation. Must ONLY be invoked from a direct user
 * button click — never on mount, load, or render.
 */
export function verifyComputationAction(computationId: string): Promise<ComputationVerifyResponse> {
  return callTool<ComputationVerifyResponse>("computation_verify", {
    computation_id: computationId,
  });
}
