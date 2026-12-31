/** The hub's HTTP API: every read and write is a governed tool call. */

import { joinNames } from "./text";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** The hub's machine-readable reason, when a call was refused. */
    readonly reasonCode?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** A write the approval gate parked: nothing changed yet. */
export class ApprovalPending extends Error {
  constructor(readonly approvalId: number) {
    super(`This change needs a human approval: approval #${approvalId} is pending in the Inbox.`);
    this.name = "ApprovalPending";
  }
}

export interface SessionMembership {
  org_id: string;
  identity: string;
  role: string;
}

export interface SessionUiCapabilities {
  dispatch_task?: boolean;
  dispatch_cancel?: boolean;
  task_add?: boolean;
  task_update?: boolean;
  message_send?: boolean;
  task_review_accept?: boolean;
  task_review_send_back?: boolean;
  approval_resolve?: boolean;
  work_proposal_decide?: boolean;
}

export type UiCapabilityKey = keyof SessionUiCapabilities;

export interface Session {
  identity: string;
  kind: string;
  verified: boolean;
  auth: "cookie" | "bearer" | "none";
  csrf_token?: string;
  org_id?: string;
  hub_owner?: boolean;
  owner_dispatch_self_approve_enabled?: boolean;
  plan_start_approval_enabled?: boolean;
  profile?: string;
  enforce_profile?: boolean;
  ui_capabilities?: SessionUiCapabilities;
  memberships?: SessionMembership[];
}

/**
 * Whether the signed-in session's effective profile admits `cap`.
 * When `ui_capabilities` is absent (for example before the session loads),
 * returns `true` so existing views wait for the real answer rather than
 * falsely claiming a refusal.
 */
export function sessionHasCapability(
  session: Session | null | undefined,
  cap: UiCapabilityKey,
): boolean {
  const caps = session?.ui_capabilities;
  if (!caps || caps[cap] === undefined) return true;
  return caps[cap] === true;
}

/**
 * Explain before the click why an action is unavailable under the session's
 * current profile and name the exact setting to change (`#3483`).
 */
export function profileCapabilityHint(
  session: Session | null | undefined,
  actions: string | readonly string[],
  missingTools: readonly string[],
): string | null {
  if (!session || missingTools.length === 0) return null;
  const profile = session.profile?.trim() || "your current profile";
  const toolList = missingTools.join(", ");
  const labels = typeof actions === "string" ? [actions] : actions;
  const unavailable = `${joinNames(labels)} ${labels.length > 1 ? "are" : "is"} unavailable`;
  const orgId = (session.org_id ?? "default").trim() || "default";
  if (orgId === "default" && session.hub_owner === true) {
    const owner = session.identity?.trim() || "operator";
    return `Your current profile (${profile}) does not include ${toolList}, so ${unavailable}. Set [profiles] ${owner} = "coordinator" in config.toml and restart the hub.`;
  }
  return `Your current profile (${profile}) does not include ${toolList}, so ${unavailable}. Ask an organization owner to assign a profile that includes ${toolList} (such as coordinator).`;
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

export async function fetchSession(signal?: AbortSignal): Promise<Session> {
  const resp = await fetch("/api/session", { signal: signal ?? null });
  const body = await readJson(resp);
  if (!resp.ok) throw errorFrom(resp, body);
  return body as unknown as Session;
}

/**
 * Call one tool. The browser session's CSRF token is read per call, so a new
 * sign-in in another tab cannot leave this one with a stale token.
 */
export async function callTool<T>(name: string, args: object, signal?: AbortSignal): Promise<T> {
  const session = await fetchSession(signal);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (session.csrf_token) headers["x-csrf-token"] = session.csrf_token;
  const resp = await fetch(`/api/tools/${encodeURIComponent(name)}`, {
    method: "POST",
    headers,
    body: JSON.stringify(args),
    signal: signal ?? null,
  });
  const body = await readJson(resp);
  if (resp.status === 202 && typeof body.approval_id === "number") throw new ApprovalPending(body.approval_id);
  if (!resp.ok) throw errorFrom(resp, body);
  return body as T;
}
