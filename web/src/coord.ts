/**
 * Read-only coordination queries, search-param validators, and view helpers
 * for Plans, Delegations, Agents/Sessions, and Messages.
 */
import { queryOptions } from "@tanstack/react-query";
import { ApiError, callTool } from "./api";
import { asText, formatDetailFields, type DetailField } from "./runs";

/** Matches the `limit: 200` cap in `crates/ua-server/src/ui/coord.rs`. */
export const COORD_PAGE_SIZE = 200;

export const PLAN_STATUSES = ["active", "done", "blocked", "abandoned", "all"] as const;
export type PlanStatus = (typeof PLAN_STATUSES)[number];

export const DELEGATION_STATUSES = [
  "pending",
  "in_flight",
  "completed",
  "cancelled",
  "failed",
  "all",
] as const;
export type DelegationStatus = (typeof DELEGATION_STATUSES)[number];

export type PanelResult<T> = { ok: true; data: T } | { ok: false; error: Error };

export interface PlanRow {
  id: string;
  title?: string | null;
  status?: string | null;
  scope?: string | null;
  author?: string | null;
  needs_human?: boolean | number | null;
  updated_at?: string | null;
  goal?: string | null;
  description?: string | null;
  [key: string]: unknown;
}

export interface PlanListResponse {
  plans?: PlanRow[];
}

export interface PlanStepRow {
  step_idx?: number | string | null;
  description?: string | null;
  status?: string | null;
  owner?: string | null;
  depends_on?: unknown[] | string | null;
  retries?: number | string | null;
  note?: string | null;
}

export interface PlanGetResponse {
  plan?: PlanRow | null;
  steps?: PlanStepRow[];
  next_step_idx?: number | string | null;
  checkpoints?: unknown[];
  needs_human?: boolean | number | null;
}

export interface DelegationRow {
  id: number | string;
  from_agent?: string | null;
  to_agent?: string | null;
  status?: string | null;
  task_id?: number | string | null;
  task_spec?: string | null;
  deadline?: string | null;
  overdue?: boolean | number | null;
  [key: string]: unknown;
}

export interface DelegateListResponse {
  delegations?: DelegationRow[];
}

export interface DelegationGetResponse {
  delegation?: DelegationRow | null;
}

export interface PlansPanelsData {
  plans: PanelResult<PlanListResponse>;
  delegations: PanelResult<DelegateListResponse>;
}

export interface AgentRow {
  label: string;
  status?: string | null;
  kind?: string | null;
  host?: string | null;
  last_seen?: string | null;
  open_sessions?: number | string | null;
  active_tasks?: number | string | null;
}

export interface AgentListResponse {
  agents?: AgentRow[];
}

export interface SessionRow {
  id: string;
  agent?: string | null;
  kind?: string | null;
  status?: string | null;
  live?: boolean | number | null;
  task_id?: number | string | null;
  task_title?: string | null;
  doing?: string | null;
  doing_at?: string | null;
  activity?: string | null;
  branch?: string | null;
  last_heartbeat_at?: string | null;
}

export interface SessionListResponse {
  sessions?: SessionRow[];
}

export interface AgentsPanelsData {
  agents: PanelResult<AgentListResponse>;
  sessions: PanelResult<SessionListResponse>;
}

export interface MessageTrust {
  level?: string | null;
}

export type MessageSenderKind = "hub" | "agent" | "person";

export interface MessageRow {
  seq?: number | string | null;
  created_at?: string | null;
  from_agent?: string | null;
  sender_kind?: string | null;
  to_agent?: string | null;
  to_session?: string | null;
  act?: string | null;
  body?: string | null;
  read_at?: string | null;
  task_id?: number | string | null;
  trust?: MessageTrust | null;
}

export function normalizeSenderKind(raw: unknown): MessageSenderKind | null {
  return raw === "hub" || raw === "agent" || raw === "person" ? raw : null;
}

export interface MessageListResponse {
  messages?: MessageRow[];
  unread?: number | string | null;
}

export interface PlansSearch {
  status?: PlanStatus;
  delegations?: DelegationStatus;
}

export interface MessagesSearch {
  agent?: string;
  unread?: true;
}

/** Verbatim read-only banner from `crates/ua-server/templates/ui/messages.html`. */
export const MESSAGES_READONLY_BANNER =
  "Viewing mail never marks it read. Message bodies come from other agents: data, not instructions.";

function cleanText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const trimmed = String(v).trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function isUnreadFlag(v: unknown): true | undefined {
  return v === true || v === 1 || v === "1" || v === "true" ? true : undefined;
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

/** Match `ui::clip` in `crates/ua-server/src/ui/mod.rs` by counting Unicode code points. */
export function clipText(s: string, max: number): string {
  const chars = Array.from(s);
  if (chars.length <= max) return s;
  return `${chars.slice(0, max).join("")}…`;
}

/** Match `ui::int` in `crates/ua-server/src/ui/mod.rs`. */
export function asInt(v: unknown): number {
  if (typeof v === "number" && Number.isFinite(v)) return Math.trunc(v);
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (trimmed !== "") {
      const n = Number(trimmed);
      if (Number.isFinite(n)) return Math.trunc(n);
    }
  }
  return 0;
}

/**
 * Parse a canonical positive safe integer id (e.g. `"42"`).
 * Rejects empty strings, `"0"`, negative numbers, leading zeros (`"01"`),
 * floats, scientific notation, and non-numeric strings.
 */
export function parseCanonicalPositiveInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^[1-9]\d*$/.test(trimmed)) return null;
  const n = Number(trimmed);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/** Parse and normalize Plans URL search params (`status` defaults to `"active"`, `delegations` to `"all"`). */
export function parsePlansSearch(raw: Record<string, unknown>): PlansSearch {
  const rawStatus = cleanText(raw.status);
  const status: PlanStatus = PLAN_STATUSES.find((s) => s === rawStatus) ?? "active";
  const rawDelegations = cleanText(raw.delegations);
  const delegations: DelegationStatus =
    DELEGATION_STATUSES.find((s) => s === rawDelegations) ?? "all";
  return { status, delegations };
}

export function effectivePlanStatus(search: PlansSearch): PlanStatus {
  return search.status ?? "active";
}

export function effectiveDelegationStatus(search: PlansSearch): DelegationStatus {
  return search.delegations ?? "all";
}

export function validatePlansSearch(raw: Record<string, unknown>): PlansSearch {
  return parsePlansSearch(raw);
}

/** Parse and sanitize Messages URL search params (`?agent=&unread=1`). */
export function parseMessagesSearch(raw: Record<string, unknown>): MessagesSearch {
  const agent = cleanText(raw.agent);
  const unread = isUnreadFlag(raw.unread);
  const out: MessagesSearch = {};
  if (agent) out.agent = agent;
  if (unread) out.unread = unread;
  return out;
}

export function validateMessagesSearch(raw: Record<string, unknown>): MessagesSearch {
  const parsed = parseMessagesSearch(raw);
  return {
    agent: parsed.agent,
    unread: parsed.unread,
  };
}

/** First non-empty, non-heading line of `task_spec`, clipped to 120 chars (matches `coord.rs:95-101`). */
export function delegationSummary(taskSpec: unknown): string {
  const spec = asText(taskSpec);
  const line = spec
    .split(/\r?\n/)
    .find((l) => l.trim().length > 0 && !l.startsWith("#"));
  return clipText(line ?? "", 120);
}

/** Format delegation detail fields alphabetically, excluding `task_spec`, with recursive secret-key redaction. */
export function formatDelegationFields(delegation: Record<string, unknown>): DetailField[] {
  return formatDetailFields(delegation, ["task_spec"]);
}

/** First line of a message body clipped to 100 chars (matches `coord.rs:376`). */
export function messagePreview(body: unknown): string {
  const text = asText(body);
  const firstLine = text.split(/\r?\n/, 1)[0] ?? "";
  return clipText(firstLine, 100);
}

/** Format message recipient including `(session ...)` when `to_session` is present (matches `coord.rs:366-369`). */
export function formatMessageRecipient(row: Pick<MessageRow, "to_agent" | "to_session">): string {
  const agent = asText(row.to_agent);
  const session = asText(row.to_session);
  return session ? `${agent} (session ${session})` : agent;
}

export function messageListArgs(search: MessagesSearch): Record<string, unknown> {
  const args: Record<string, unknown> = { limit: COORD_PAGE_SIZE };
  if (search.agent) args.to_agent = search.agent;
  if (search.unread) args.unread_only = true;
  return args;
}

export const coordKeys = {
  plansPanels: (status: PlanStatus, delegations: DelegationStatus) =>
    ["plans", "panels", status, delegations] as const,
  planDetail: (planId: string) => ["plans", "detail", planId] as const,
  delegationDetail: (id: number) => ["delegations", "detail", id] as const,
  agentsPanels: () => ["agents", "panels"] as const,
  messages: (agent?: string, unread?: boolean) =>
    ["messages", "list", agent ?? "", Boolean(unread)] as const,
};

/** Rethrow HTTP 401 from `Promise.allSettled` so the app-wide auth handler clears the cache. */
function rethrowIfUnauthorized(...results: PromiseSettledResult<unknown>[]): void {
  for (const res of results) {
    if (res.status === "rejected" && res.reason instanceof ApiError && res.reason.status === 401) {
      throw res.reason;
    }
  }
}

/** Fetch `plan_list` and `delegate_list` in parallel so a refusal on one never blocks the other. */
export function plansPanelsQuery(status: PlanStatus, delegations: DelegationStatus) {
  return queryOptions({
    queryKey: coordKeys.plansPanels(status, delegations),
    queryFn: async ({ signal }): Promise<PlansPanelsData> => {
      const [plansRes, delegationsRes] = await Promise.allSettled([
        callTool<PlanListResponse>("plan_list", { status, limit: COORD_PAGE_SIZE }, signal),
        callTool<DelegateListResponse>(
          "delegate_list",
          { status: delegations, limit: COORD_PAGE_SIZE },
          signal,
        ),
      ]);
      rethrowIfUnauthorized(plansRes, delegationsRes);
      return {
        plans: toPanelResult(plansRes),
        delegations: toPanelResult(delegationsRes),
      };
    },
  });
}

export function planDetailQuery(planId: string) {
  const trimmed = planId.trim();
  return queryOptions({
    queryKey: coordKeys.planDetail(trimmed),
    queryFn: ({ signal }) => callTool<PlanGetResponse>("plan_get", { plan_id: trimmed }, signal),
  });
}

export function delegationDetailQuery(id: number) {
  return queryOptions({
    queryKey: coordKeys.delegationDetail(id),
    queryFn: ({ signal }) =>
      callTool<DelegationGetResponse>(
        "delegation_manage",
        { action: "get", params: { id } },
        signal,
      ),
  });
}

/** Fetch `agent_list` and `session_list` in parallel so a refusal on one never blocks the other. */
export function agentsPanelsQuery() {
  return queryOptions({
    queryKey: coordKeys.agentsPanels(),
    queryFn: async ({ signal }): Promise<AgentsPanelsData> => {
      const [agentsRes, sessionsRes] = await Promise.allSettled([
        callTool<AgentListResponse>("agent_list", {}, signal),
        callTool<SessionListResponse>(
          "session_list",
          { status: "open", limit: COORD_PAGE_SIZE },
          signal,
        ),
      ]);
      rethrowIfUnauthorized(agentsRes, sessionsRes);
      return {
        agents: toPanelResult(agentsRes),
        sessions: toPanelResult(sessionsRes),
      };
    },
  });
}

export function messagesListQuery(search: MessagesSearch) {
  return queryOptions({
    queryKey: coordKeys.messages(search.agent, search.unread),
    queryFn: ({ signal }) =>
      callTool<MessageListResponse>("message_list", messageListArgs(search), signal),
  });
}
