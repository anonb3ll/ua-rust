/** The hub's HTTP API: every read and write is a governed tool call. */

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

export interface Session {
  identity: string;
  kind: string;
  verified: boolean;
  auth: "cookie" | "bearer" | "none";
  csrf_token?: string;
  org_id?: string;
  hub_owner?: boolean;
  owner_dispatch_self_approve_enabled?: boolean;
  memberships?: SessionMembership[];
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
