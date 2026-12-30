/** Approvals inbox & detail reads, governed actions, and pending-queue attestation. */
import { queryOptions } from "@tanstack/react-query";
import { ApiError, ApprovalPending, callTool, fetchSession } from "./api";

export interface CallerProvenance {
  source: string;
  client_name: string;
  client_version?: string | null;
  harness?: string | null;
}

/** What a pending call would change now. Read when the page loads; the approval does not bind it. */
export interface ApprovalEffect {
  kind?: string;
  task_id?: number;
  found?: boolean;
  title?: string;
  status?: string;
  subtasks?: number;
  error?: string;
}

/** What the agent that asked says it is doing: its own words. */
export interface ApprovalRequester {
  agent?: string | null;
  live_sessions?: number;
  sessions?: {
    session_id: string;
    task_id?: number | null;
    task_title?: string | null;
    doing?: string | null;
    doing_at?: string | null;
  }[];
  error?: string;
}

export interface ApprovalDisplay {
  effect?: ApprovalEffect | null;
  requester?: ApprovalRequester | null;
  diff?: string | null;
  lines_added?: number | null;
  lines_removed?: number | null;
  note?: string | null;
}

export interface ApprovalListRow {
  id: number;
  tool: string;
  status: string;
  requested_by?: string | null;
  created_at: string;
  updated_at?: string | null;
  resolved_by?: string | null;
  resolved_at?: string | null;
  resolved_transport?: string | null;
  expires_at?: string | null;
  run_id?: string | null;
  caller_provenance?: CallerProvenance | null;
  display?: ApprovalDisplay | null;
}

export interface ReusablePass {
  id: number;
  source_approval_id: number;
  tool: string;
  requester_label: string;
  scope_kind: string;
  use_count: number;
  max_uses: number;
  approved_by: string;
  approved_transport: string;
  expires_at: string;
}

export interface ApprovalsListResponse {
  pending: ApprovalListRow[];
  approved_unconsumed: ApprovalListRow[];
  reusable_passes?: ReusablePass[];
  expired_passes: ApprovalListRow[];
  expired_passes_total: number;
  expired_passes_truncated: boolean;
  gated_tools: string[];
  pass_ttl_hours: number | null;
}

export interface ApprovalAttestation {
  id: string;
  receipt_ulid: string;
  short_version: string;
  as_of: string;
  status: string;
  stale_after?: string;
  warning?: string;
  verdict_id?: string;
  mismatch_code?: string;
  /** Populated ONLY when status is "verified" or "stale"; withheld for "pending" and "failed". */
  headline_value?: string;
}

export interface ApprovalDetailResponse {
  id: number;
  tool: string;
  status: string;
  requested_by?: string | null;
  run_id?: string | null;
  resolved_by?: string | null;
  resolved_transport?: string | null;
  caller_provenance?: CallerProvenance | null;
  reason?: string | null;
  created_at: string;
  updated_at?: string | null;
  resolved_at?: string | null;
  gate?: { kind: string; label: string } | null;
  payload?: unknown;
  display?: ApprovalDisplay | null;
  payload_complete?: boolean;
  payload_omissions?: string[];
  pass?: { state: string; expires_at?: string | null } | null;
  approver?: { may_approve: string; reason: string } | null;
  pr_url?: string | null;
  commit_sha?: string | null;
  attestation?: ApprovalAttestation | null;
}

export type ApprovalDecision = "approve" | "deny" | "revoke";

export const approvalKeys = {
  all: ["approvals"] as const,
  list: () => ["approvals", "list"] as const,
  detail: (id: number) => ["approvals", "detail", id] as const,
  attestation: () => ["approvals", "attestation"] as const,
};

/**
 * Format client-asserted caller provenance for display.
 * Missing provenance is always rendered as "unknown", never "internal".
 */
export function formatCallerProvenance(p: CallerProvenance | null | undefined): string {
  if (!p || !p.client_name || p.client_name.trim() === "") return "unknown";
  let out = p.client_name;
  if (p.client_version && p.client_version.trim() !== "") out += `/${p.client_version}`;
  if (p.harness && p.harness.trim() !== "") out += ` (harness: ${p.harness})`;
  if (p.source && p.source.trim() !== "") out += ` via ${p.source}`;
  return out;
}

export function formatTransport(transport: string | null | undefined): string {
  return transport && transport.trim() !== "" ? transport : "unknown";
}

async function readJson(resp: Response): Promise<Record<string, unknown>> {
  try {
    const body: unknown = await resp.json();
    return body !== null && typeof body === "object" ? (body as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function errorFrom(resp: Response, body: Record<string, unknown>): ApiError {
  const text = typeof body.message === "string" ? body.message : typeof body.error === "string" ? body.error : "";
  const reason = typeof body.reason_code === "string" ? body.reason_code : undefined;
  return new ApiError(resp.status, text || `The hub answered ${resp.status}.`, reason);
}

let cachedEtag: string | null = null;
let cachedList: ApprovalsListResponse | null = null;

/** Reset the conditional-GET ETag cache (used in tests). */
export function resetApprovalsCache(): void {
  cachedEtag = null;
  cachedList = null;
}

export async function fetchApprovals(signal?: AbortSignal): Promise<ApprovalsListResponse> {
  const headers: Record<string, string> = {};
  if (cachedEtag && cachedList) headers["if-none-match"] = cachedEtag;
  const resp = await fetch("/api/approvals", { headers, signal: signal ?? null });
  if (resp.status === 304 && cachedList) return cachedList;
  const body = await readJson(resp);
  if (!resp.ok) throw errorFrom(resp, body);
  const data = body as unknown as ApprovalsListResponse;
  const etag = resp.headers.get("etag");
  if (etag) {
    cachedEtag = etag;
    cachedList = data;
  } else {
    cachedEtag = null;
    cachedList = null;
  }
  return data;
}

export async function fetchApprovalDetail(id: number, signal?: AbortSignal): Promise<ApprovalDetailResponse> {
  const resp = await fetch(`/api/approvals/${encodeURIComponent(String(id))}`, { signal: signal ?? null });
  const body = await readJson(resp);
  if (!resp.ok) throw errorFrom(resp, body);
  return body as unknown as ApprovalDetailResponse;
}

export async function resolveApproval(params: {
  id: number;
  decision: ApprovalDecision;
  reason?: string;
}): Promise<Record<string, unknown>> {
  const session = await fetchSession();
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (session.csrf_token) headers["x-csrf-token"] = session.csrf_token;
  const trimmed = params.reason?.trim();
  const payload: Record<string, unknown> = { id: params.id, decision: params.decision };
  if (trimmed) payload.reason = trimmed;
  const resp = await fetch("/api/action/approval", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  const body = await readJson(resp);
  if (resp.status === 202 && typeof body.approval_id === "number") throw new ApprovalPending(body.approval_id);
  if (!resp.ok) throw errorFrom(resp, body);
  return body;
}

export async function revokeApprovalPass(params: {
  id: number;
  reason?: string;
}): Promise<Record<string, unknown>> {
  const session = await fetchSession();
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (session.csrf_token) headers["x-csrf-token"] = session.csrf_token;
  const trimmed = params.reason?.trim();
  const payload: Record<string, unknown> = { id: params.id };
  if (trimmed) payload.reason = trimmed;
  const resp = await fetch("/api/action/approval-pass", {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  const body = await readJson(resp);
  if (resp.status === 202 && typeof body.approval_id === "number") throw new ApprovalPending(body.approval_id);
  if (!resp.ok) throw errorFrom(resp, body);
  return body;
}

function summarizeRows(rows: unknown): string | undefined {
  if (!Array.isArray(rows)) return undefined;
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

interface ComputationListRow {
  computation_id?: string;
  receipt_ulid?: string;
  semantic_model_version?: string;
  as_of?: string;
  attestation_status?: string;
  stale_after?: string;
  warning?: string;
  latest_verdict_id?: string;
  mismatch_code?: string;
}

interface ComputationGetResult {
  attestation_status?: string;
  mismatch_code?: string;
  rows?: unknown;
}

/**
 * Latest attested computation receipt for `approval_queue_pending`.
 * Enforces the display gate: values are ONLY fetched and populated for
 * `verified` or `stale` receipts (re-checked on `computation_get`), never
 * for `pending` or `failed`. Returns `null` when none exists or when the
 * caller's profile does not expose `computation_list`.
 */
export async function fetchPendingAttestation(signal?: AbortSignal): Promise<ApprovalAttestation | null> {
  let listResp: { computations?: ComputationListRow[] };
  try {
    listResp = await callTool<{ computations?: ComputationListRow[] }>(
      "computation_list",
      { metric: "approval_queue_pending", limit: 1 },
      signal,
    );
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.status === 403 || e.status === 404)) return null;
    return null;
  }
  const item = listResp.computations?.[0];
  if (!item?.computation_id) return null;

  let status = item.attestation_status ?? "";
  let mismatchCode = item.mismatch_code ?? "";
  let headlineValue: string | undefined;

  if (status === "verified" || status === "stale") {
    try {
      const detail = await callTool<ComputationGetResult>(
        "computation_get",
        { computation_id: item.computation_id, include_rows: true },
        signal,
      );
      const detailStatus = detail.attestation_status ?? status;
      if (detailStatus === "verified" || detailStatus === "stale") {
        status = detailStatus;
        headlineValue = summarizeRows(detail.rows);
      } else {
        // Post-verify tamper or state change: fail closed and withhold value.
        status = detailStatus;
        if (detail.mismatch_code) mismatchCode = detail.mismatch_code;
        headlineValue = undefined;
      }
    } catch {
      headlineValue = undefined;
    }
  }

  return {
    id: item.computation_id,
    receipt_ulid: item.receipt_ulid ?? "",
    short_version: (item.semantic_model_version ?? "").slice(0, 12),
    as_of: item.as_of ?? "",
    status,
    stale_after: item.stale_after || undefined,
    warning: item.warning || undefined,
    verdict_id: item.latest_verdict_id || undefined,
    mismatch_code: mismatchCode || undefined,
    headline_value: headlineValue,
  };
}

export function verifyComputation(computationId: string): Promise<{ status?: string }> {
  return callTool<{ status?: string }>("computation_verify", { computation_id: computationId });
}

export const approvalsListQuery = (pollMs: number | false = false) =>
  queryOptions({
    queryKey: approvalKeys.list(),
    queryFn: ({ signal }) => fetchApprovals(signal),
    refetchInterval: pollMs,
  });

export const approvalDetailQuery = (id: number, pollMs: number | false = false) =>
  queryOptions({
    queryKey: approvalKeys.detail(id),
    queryFn: ({ signal }) => fetchApprovalDetail(id, signal),
    refetchInterval: pollMs,
  });

export const pendingAttestationQuery = (pollMs: number | false = false) =>
  queryOptions({
    queryKey: approvalKeys.attestation(),
    queryFn: ({ signal }) => fetchPendingAttestation(signal),
    refetchInterval: pollMs,
  });
