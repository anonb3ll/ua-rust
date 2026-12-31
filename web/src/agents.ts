/**
 * Unified Agents screen queries, pure client-side joins, startability
 * classification, task assignment, and agent messaging / reply threads.
 *
 * Initial page load uses existing read tools only (`agent_list`, `session_list`,
 * `node_list`, `coordination_manage` `question_list`, `approval_pending`,
 * `run_list`, and compact `task_list`). Finished tasks live in their own
 * longer-lived query so session/question refreshes do not re-read them on every
 * live event. Open tasks for assignment and per-agent message threads are
 * fetched lazily only when their inline panel is opened. Every panel settles
 * independently via `Promise.allSettled` and checks truncation flags so a
 * failed or truncated read never marks an agent as free or displays a stale
 * task as newest.
 */
import { queryOptions } from "@tanstack/react-query";
import {
  ApiError,
  callTool,
  profileCapabilityHint,
  sessionHasCapability,
  type Session,
} from "./api";
import {
  type ApprovalDetailResponse,
  type ApprovalListRow,
  fetchApprovalDetail,
} from "./approvals";
import {
  type AgentListResponse,
  type AgentRow,
  asInt,
  COORD_PAGE_SIZE,
  type MessageListResponse,
  type MessageRow,
  type MessageSenderKind,
  normalizeSenderKind,
  type PanelResult,
  parseCanonicalPositiveInt,
  type SessionListResponse,
  type SessionRow,
} from "./coord";
import { dispatchStop } from "./dispatchStop";
import { asText, isTruthy, parseTaskId, type RunListResponse, type RunRow } from "./runs";
import type { Priority, TaskObjectResponse } from "./tasks";

/** Non-agent node backends excluded from dispatch_task routing (`dispatch/tools.rs`). */
const NON_RUNNABLE_BACKENDS = new Set(["acceptance", "command"]);

/** Live dispatch run states (`crates/ua-tools/src/families/dispatch/states.rs`). */
const LIVE_DISPATCH_STATES = new Set(["claimed", "launched", "running"]);

/** Look back 7 days for recent completed tasks with a compact limit large enough to avoid truncation. */
export const RECENT_DONE_WINDOW_DAYS = 7;
export const DONE_TASKS_LIMIT = 1000;
export const DONE_TASKS_STALE_MS = 5 * 60_000;

export interface NodeRepoRow {
  name?: string | null;
  path?: string | null;
  realpath?: string | null;
  root?: string | null;
  root_realpath?: string | null;
}

export interface NodeRow {
  node: string;
  agent?: string | null;
  status?: string | null;
  live?: boolean | number | null;
  backends?: string[] | null;
  detail?: string | null;
  worktree_roots?: string[] | null;
  repos?: NodeRepoRow[] | null;
}

export interface OwnedNodeRepo {
  name: string;
  path: string;
  realpath: string;
  root: string;
  rootRealpath: string;
}

export interface OwnedNodeInfo {
  node: string;
  status: string;
  live: boolean;
  runnableBackends: string[];
  /** Node list detail level (`"full"` vs `"summary"`). */
  detail: "full" | "summary" | null;
  /** Configured node worktree roots when returned by `node_list` (`detail: "full"`), else `null`. */
  worktreeRoots: string[] | null;
  /** Validated repos reported by `node_list` (`detail: "full"`), excluding root-escaping symlinks, else `null`. */
  repos: OwnedNodeRepo[] | null;
}

export type DispatchStopState = NonNullable<ReturnType<typeof dispatchStop>>;

export interface LiveDispatchRun {
  runId: string;
  taskId: number | null;
  state: string;
  harness: string;
  evidenceRef: string;
  startedAt: string;
  leaseExpiresAt: string;
  attempt: number | null;
  fence: number | null;
  terminationOutcome: string;
  stopState: DispatchStopState | null;
}

export interface NodeListResponse {
  nodes?: NodeRow[];
}

export interface OpenQuestionRow {
  question_id: string;
  asked_by?: string | null;
  session_id?: string | null;
  task_id?: number | string | null;
  question?: string | null;
  why?: string | null;
  blocks?: string | null;
  created_at?: string | null;
}

export interface QuestionListResponse {
  questions?: OpenQuestionRow[];
  count?: number | string | null;
  total?: number | string | null;
  state?: string | null;
}

export interface ApprovalPendingResponse {
  pending?: ApprovalListRow[];
}

export interface CompactTaskRow {
  id: number | string;
  title?: string | null;
  status?: string | null;
  claimed_by?: string | null;
  next_owner?: string | null;
  waiting_on?: string | null;
  worktree_path?: string | null;
  updated_at?: string | null;
  completed_at?: string | null;
}

export interface CompactTaskListResponse {
  tasks?: CompactTaskRow[];
  truncated?: boolean | number;
}

export interface SessionsPanelResponse extends SessionListResponse {
  open?: number | string | null;
  live?: number | string | null;
  total?: number | string | null;
  truncated?: boolean | number;
}

export interface AgentsBoardData {
  agents: PanelResult<AgentListResponse>;
  sessions: PanelResult<SessionsPanelResponse>;
  nodes: PanelResult<NodeListResponse>;
  questions: PanelResult<QuestionListResponse>;
  approvals: PanelResult<ApprovalPendingResponse>;
  runs: PanelResult<RunListResponse>;
  doingTasks: PanelResult<CompactTaskListResponse>;
}

export type AgentStartability =
  | { state: "startable"; label: "ua can start this agent"; detail: string }
  | { state: "manual"; label: "started by hand / unknown"; detail: string | null }
  | { state: "unknown_error"; label: "unknown (nodes unavailable)"; detail: null };

export type AgentLastResult =
  | {
      kind: "run";
      runId: string;
      runKind: string;
      outcome: string;
      taskId: number | null;
      at: string;
    }
  | {
      kind: "task";
      taskId: number;
      title: string;
      status: string;
      at: string;
    };

export type AgentSummaryState =
  | "waiting_on_person"
  | "working"
  | "holding_work"
  | "incomplete"
  | "free"
  | "not_running";

export interface JoinedAgent {
  label: string;
  liveness: string;
  kind: string;
  host: string;
  lastSeen: string;
  rosterOpenSessions: number;
  rosterActiveTasks: number;
  sessions: SessionRow[];
  claimedTasks: CompactTaskRow[];
  /** Claimed `doing` tasks not already linked on one of this agent's open sessions. */
  extraClaimedTasks: CompactTaskRow[];
  /** Unclaimed `open` tasks assigned to this agent via `next_owner` (waiting for claim). */
  assignedTasks: CompactTaskRow[];
  questions: OpenQuestionRow[];
  approvals: ApprovalListRow[];
  lastResult: AgentLastResult | null;
  startability: AgentStartability;
  ownedNodes: OwnedNodeInfo[];
  startableNodes: OwnedNodeInfo[];
  liveDispatchRuns: LiveDispatchRun[];
  summaryState: AgentSummaryState;
}

export interface PanelWarning {
  key: string;
  label: string;
  message: string;
}

export interface JoinedAgentsBoard {
  active: JoinedAgent[];
  offline: JoinedAgent[];
  failedPanels: PanelWarning[];
  truncatedPanels: PanelWarning[];
  /** True when sessions, doing tasks, questions, or approvals failed or were truncated. */
  workStatusIncomplete: boolean;
  /** True when questions or approvals could not be read. */
  waitStatusIncomplete: boolean;
  /** True when runs failed, completed tasks failed, or completed tasks were truncated. */
  lastResultIncomplete: boolean;
  /** True specifically when completed tasks came back truncated (newest done task may be missing). */
  doneTasksTruncated: boolean;
  /** True when `agent_list` itself failed. */
  rosterFailed: boolean;
  /** True when `session_list` failed. */
  sessionsFailed: boolean;
  /** True when `task_list(status="doing")` failed. */
  doingTasksFailed: boolean;
  /** True when `task_list(status="open")` failed. */
  openTasksFailed: boolean;
  /** True when `task_list(status="open")` came back truncated. */
  openTasksTruncated: boolean;
}

export const agentsKeys = {
  all: ["agents"] as const,
  board: () => ["agents", "board"] as const,
  doneTasks: () => ["agents", "done-tasks"] as const,
  openTasks: () => ["agents", "open-tasks"] as const,
  messagesAll: () => ["agents", "messages"] as const,
  messages: (agent: string) => ["agents", "messages", agent] as const,
};

export const AGENT_MESSAGE_ACTS = ["request", "inform", "query"] as const;
export type AgentMessageAct = (typeof AGENT_MESSAGE_ACTS)[number];

export interface AgentMessageDelivery {
  state?: string | null;
  mode?: string | null;
  visible_to_recipient?: boolean | null;
  admitted_at?: string | null;
  appended?: string | null;
  read_at?: string | null;
  terminal?: string | null;
  terminal_at?: string | null;
  summary?: string | null;
}

export interface AgentMessageAvailability {
  agent?: string | null;
  availability?: string | null;
  reason?: string | null;
  registry_state?: string | null;
  liveness?: string | null;
  live_session?: boolean | null;
  last_seen?: string | null;
}

export interface AgentSessionFallback {
  requested?: string | null;
  reason?: string | null;
  delivered_as?: string | null;
}

export interface AgentMessageRow extends MessageRow {
  message_id?: string | null;
  conversation_id?: string | null;
  reply_to?: string | null;
  from_session?: string | null;
  sender_verified?: boolean | null;
  expects_reply?: boolean | number | null;
  acked_at?: string | null;
  answered?: boolean | number | null;
  answered_by?: string | null;
  status?: string | null;
  delivery?: AgentMessageDelivery | null;
}

export interface AgentMessageListResponse extends MessageListResponse {
  messages?: AgentMessageRow[];
}

export interface MessageSendResponse {
  accepted?: boolean;
  duplicate?: boolean;
  message_id?: string | null;
  seq?: number | string | null;
  act?: string | null;
  conversation_id?: string | null;
  from_agent?: string | null;
  sender_kind?: string | null;
  to_agent?: string | null;
  to_session?: string | null;
  task_id?: number | string | null;
  reply_to?: string | null;
  expects_reply?: boolean;
  availability?: AgentMessageAvailability | null;
  delivery?: AgentMessageDelivery | null;
  target_live?: boolean | null;
  session_fallback?: AgentSessionFallback | null;
  delivery_warning?: string | null;
  loop_warning?: string | null;
  redacted?: number;
}

export interface DeliveryNotice {
  tone: "ok" | "neutral" | "warn";
  headline: string;
  details: string[];
  messageId: string | null;
  seq: number | null;
  conversationId: string | null;
  senderKind: MessageSenderKind | null;
  taskId: number | null;
}

export interface AgentConversationThread {
  conversationId: string;
  latestSeq: number;
  messages: AgentMessageRow[];
}

export interface AgentMessagesData {
  rows: AgentMessageRow[];
  threads: AgentConversationThread[];
  totalMessages: number;
  inboundError: Error | null;
  outboundError: Error | null;
}

export interface PartitionedAgentMessages {
  directThreads: AgentConversationThread[];
  allThreads: AgentConversationThread[];
  otherCount: number;
}

export const AGENT_MESSAGES_LIMIT = 50;
export const AGENT_OPEN_TASKS_LIMIT = 200;

/**
 * Mint an ASCII idempotency / message key valid for both `task_add`/`task_update`
 * (`idempotency_key`, <= 200 chars, not starting with `handoff:`) and `message_send`
 * (`message_id`, `[A-Za-z0-9._:-]`, not starting with `ts:`).
 */
export function mintActionKey(prefix: string): string {
  const suffix =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  return `${prefix}-${suffix}`;
}

/** Lazy read of open tasks for the inline Assign task panel. */
export function agentOpenTasksQuery() {
  return queryOptions({
    queryKey: agentsKeys.openTasks(),
    queryFn: ({ signal }) =>
      callTool<CompactTaskListResponse>(
        "task_list",
        { status: "open", fields: "compact", limit: AGENT_OPEN_TASKS_LIMIT },
        signal,
      ),
  });
}

/**
 * Lazy read-only fetch of messages to and from one agent so reply threads are
 * readable in place without marking any mailbox read.
 */
export function agentMessagesQuery(agent: string) {
  return queryOptions({
    queryKey: agentsKeys.messages(agent),
    queryFn: async ({ signal }): Promise<AgentMessagesData> => {
      const [toRes, fromRes] = await Promise.allSettled([
        callTool<AgentMessageListResponse>(
          "message_list",
          { to_agent: agent, limit: AGENT_MESSAGES_LIMIT },
          signal,
        ),
        callTool<AgentMessageListResponse>(
          "message_list",
          { from_agent: agent, limit: AGENT_MESSAGES_LIMIT },
          signal,
        ),
      ]);
      rethrowIfUnauthorized(toRes, fromRes);
      const inbound = toPanelResult(toRes);
      const outbound = toPanelResult(fromRes);
      const rawRows: AgentMessageRow[] = [];
      if (inbound.ok) rawRows.push(...(inbound.data.messages ?? []));
      if (outbound.ok) rawRows.push(...(outbound.data.messages ?? []));
      const rows = dedupeAgentMessages(rawRows);
      const threads = groupAgentMessages(rows);
      return {
        rows,
        threads,
        totalMessages: rows.length,
        inboundError: inbound.ok ? null : inbound.error,
        outboundError: outbound.ok ? null : outbound.error,
      };
    },
  });
}

export function dedupeAgentMessages(rows: AgentMessageRow[]): AgentMessageRow[] {
  const seen = new Map<string, AgentMessageRow>();
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    const mid = asText(row.message_id).trim();
    const seq = asInt(row.seq);
    const key = mid || (seq > 0 ? `seq:${seq}` : `idx:${i}`);
    if (!seen.has(key)) {
      seen.set(key, row);
    }
  }
  return Array.from(seen.values());
}

/** True when `m` is directly between `personLabel` and `agentLabel`. */
export function isDirectConversationMessage(
  m: AgentMessageRow,
  agentLabel: string,
  personLabel: string,
): boolean {
  if (!personLabel) return false;
  const from = asText(m.from_agent).trim();
  const to = asText(m.to_agent).trim();
  return (from === agentLabel && to === personLabel) || (from === personLabel && to === agentLabel);
}

/**
 * Only offer Reply on messages this agent sent to the signed-in person, so a
 * reply never claims to answer a third agent while actually sending to this one.
 */
export function canReplyToAgentMessage(
  m: AgentMessageRow,
  agentLabel: string,
  personLabel: string,
): boolean {
  if (!personLabel) return false;
  const mid = asText(m.message_id).trim();
  if (!mid) return false;
  return asText(m.from_agent).trim() === agentLabel && asText(m.to_agent).trim() === personLabel;
}

/** Split deduplicated messages into the person's own conversation vs all mail involving the agent. */
export function partitionAgentMessages(
  rows: AgentMessageRow[],
  agentLabel: string,
  personLabel: string,
): PartitionedAgentMessages {
  const deduped = dedupeAgentMessages(rows);
  const directRows = deduped.filter((m) => isDirectConversationMessage(m, agentLabel, personLabel));
  return {
    directThreads: groupAgentMessages(directRows),
    allThreads: groupAgentMessages(deduped),
    otherCount: deduped.length - directRows.length,
  };
}

/**
 * Deduplicate merged `to_agent` and `from_agent` rows and group into
 * conversations ordered newest-thread-first, chronological inside each thread.
 */
export function groupAgentMessages(rows: AgentMessageRow[]): AgentConversationThread[] {
  const deduped = dedupeAgentMessages(rows);

  const byConversation = new Map<string, AgentMessageRow[]>();
  for (const row of deduped) {
    const cid = asText(row.conversation_id).trim() || asText(row.message_id).trim() || `seq-${asInt(row.seq)}`;
    const list = byConversation.get(cid) ?? [];
    list.push(row);
    byConversation.set(cid, list);
  }

  const threads: AgentConversationThread[] = [];
  for (const [conversationId, messages] of byConversation.entries()) {
    messages.sort((a, b) => {
      const seqDiff = asInt(a.seq) - asInt(b.seq);
      if (seqDiff !== 0) return seqDiff;
      return asText(a.created_at).localeCompare(asText(b.created_at));
    });
    const latestSeq = messages.reduce((max, m) => Math.max(max, asInt(m.seq)), 0);
    threads.push({ conversationId, latestSeq, messages });
  }

  threads.sort((a, b) => {
    const seqDiff = b.latestSeq - a.latestSeq;
    if (seqDiff !== 0) return seqDiff;
    return b.conversationId.localeCompare(a.conversationId);
  });
  return threads;
}

/**
 * Check whether assigning `task` to `targetAgent` would assign over another
 * agent or target a closed task.
 */
export function assessTaskAssignmentConflict(
  task: Pick<CompactTaskRow, "id" | "status" | "claimed_by" | "next_owner">,
  targetAgent: string,
): string[] {
  const warnings: string[] = [];
  const id = parseTaskId(task.id);
  const label = id !== null ? `Task #${id}` : "This task";
  const status = asText(task.status).trim().toLowerCase();
  const claimedBy = asText(task.claimed_by).trim();
  const nextOwner = asText(task.next_owner).trim();

  if (status === "done" || status === "cancelled") {
    warnings.push(`${label} is already ${status}.`);
  }
  if (claimedBy && claimedBy !== targetAgent) {
    warnings.push(`${label} is currently claimed by ${claimedBy}.`);
  }
  if (nextOwner && nextOwner !== targetAgent) {
    warnings.push(`${label} is already assigned to ${nextOwner}.`);
  }
  return warnings;
}

/** Look up one task by id before assigning when it is not in the loaded open-tasks page. */
export async function fetchTaskForAssignCheck(taskId: number): Promise<CompactTaskRow> {
  const res = await callTool<TaskObjectResponse>("platform_object_get", {
    kind: "task",
    id: String(taskId),
  });
  return {
    id: res.task.id,
    title: res.task.title,
    status: res.task.status,
    claimed_by: res.task.claimed_by,
    next_owner: res.task.next_owner,
    waiting_on: res.task.waiting_on,
    worktree_path: res.task.worktree_path ?? null,
    updated_at: res.task.updated_at,
    completed_at: res.task.completed_at,
  };
}

/**
 * Turn `message_send`'s own `availability`, `delivery`, `target_live`, and
 * warning fields into an honest delivery notice. Never claims push delivery
 * when the hub reports `mailbox_pull` / `appended: "no"`.
 */
export function describeMessageDelivery(res: MessageSendResponse): DeliveryNotice {
  const recipient = asText(res.to_agent).trim() || "the agent";
  const toSession = asText(res.to_session).trim();
  const avail = res.availability;
  const availState = asText(avail?.availability).trim().toLowerCase();
  const availReason = asText(avail?.reason).trim().toLowerCase();
  const regState = asText(avail?.registry_state).trim().toLowerCase();
  const hasLiveSession = res.target_live === true || avail?.live_session === true;
  const pushed = asText(res.delivery?.appended).trim().toLowerCase() === "yes";

  let tone: DeliveryNotice["tone"] = "neutral";
  let headline: string;

  if (availState === "unavailable") {
    tone = "warn";
    const stateText = regState || "unavailable";
    headline = `Stored in ${recipient}'s mailbox — agent is ${stateText}; it will wait until resumed and the agent checks its inbox.`;
  } else if (hasLiveSession) {
    tone = "ok";
    if (toSession) {
      headline = pushed
        ? `Delivered to live session ${toSession} for ${recipient}.`
        : `Stored for live session ${toSession} — visible now when ${recipient} checks its inbox (mailbox pull, not pushed into the session).`;
    } else {
      headline = pushed
        ? `Delivered to ${recipient}'s live session.`
        : `Stored in ${recipient}'s mailbox — a live session is running; visible now when ${recipient} checks its inbox (mailbox pull, not pushed into the session).`;
    }
  } else if (availState === "degraded") {
    tone = "warn";
    headline = `Stored in ${recipient}'s mailbox (no live session) — will be seen when ${recipient} next checks its inbox.`;
  } else if (availReason === "recent_heartbeat") {
    tone = "neutral";
    headline = `Stored in ${recipient}'s mailbox (recent heartbeat, no live session) — will be seen when ${recipient} next checks its inbox.`;
  } else if (availState === "reachable_by_mailbox") {
    tone = "neutral";
    headline = `Stored in ${recipient}'s mailbox — will be seen when ${recipient} next checks its inbox.`;
  } else {
    tone = availState === "unknown" ? "warn" : "neutral";
    headline = `Stored in ${recipient}'s mailbox — no live session recorded; will be seen when ${recipient} next checks its inbox.`;
  }

  const details: string[] = [];
  if (res.session_fallback) {
    const req = asText(res.session_fallback.requested).trim();
    const reason = asText(res.session_fallback.reason).trim();
    if (req) {
      details.push(
        `Session ${req} was ${reason || "unavailable"}; delivered as label mail to ${recipient} instead.`,
      );
      if (tone === "ok") tone = "warn";
    }
  }
  const deliveryWarning = asText(res.delivery_warning).trim();
  if (deliveryWarning) {
    details.push(deliveryWarning);
    tone = "warn";
  }
  const loopWarning = asText(res.loop_warning).trim();
  if (loopWarning) {
    details.push(loopWarning);
    tone = "warn";
  }
  if (typeof res.redacted === "number" && res.redacted > 0) {
    details.push(`${res.redacted} secret-like value(s) redacted by the hub.`);
  }
  const summary = asText(res.delivery?.summary).trim();
  if (summary) {
    details.push(summary);
  }

  const rawSeq = asInt(res.seq);
  return {
    tone,
    headline,
    details,
    messageId: asText(res.message_id).trim() || null,
    seq: rawSeq > 0 ? rawSeq : null,
    conversationId: asText(res.conversation_id).trim() || null,
    senderKind: normalizeSenderKind(res.sender_kind),
    taskId: parseTaskId(res.task_id),
  };
}

export interface SendAgentMessageInput {
  toAgent: string;
  act: AgentMessageAct;
  body: string;
  messageId?: string;
  toSession?: string;
  taskId?: number | null;
  replyTo?: string;
  conversationId?: string;
  expectsReply?: boolean;
}

/**
 * Send one message via `message_send`. Never sends `sender_kind`: the hub
 * derives it server-side from the authenticated caller's credential.
 */
export async function sendAgentMessage(
  input: SendAgentMessageInput,
): Promise<MessageSendResponse> {
  const args: Record<string, unknown> = {
    to_agent: input.toAgent,
    act: input.act,
    body: input.body,
    expects_reply: Boolean(input.expectsReply),
  };
  const messageId = input.messageId?.trim();
  if (messageId) args.message_id = messageId;
  const session = input.toSession?.trim();
  if (session) args.to_session = session;
  if (typeof input.taskId === "number" && Number.isSafeInteger(input.taskId) && input.taskId > 0) {
    args.task_id = input.taskId;
  }
  const replyTo = input.replyTo?.trim();
  if (replyTo) args.reply_to = replyTo;
  const conversationId = input.conversationId?.trim();
  if (conversationId) args.conversation_id = conversationId;
  return callTool<MessageSendResponse>("message_send", args);
}

export function defaultAssignMessage(taskId: number, title?: string | null): string {
  const cleanTitle = asText(title).trim();
  return cleanTitle
    ? `Assigned task #${taskId}: ${cleanTitle}. Please review and claim it when ready.`
    : `Assigned task #${taskId}. Please review and claim it when ready.`;
}

export type AssignFailureStep = "add" | "update" | "message";

/** Captures which step failed or parked during task assignment so partial progress is shown honestly. */
export class AssignStepError extends Error {
  constructor(
    readonly step: AssignFailureStep,
    readonly taskId: number | null,
    readonly causeError: Error,
  ) {
    super(causeError.message);
    this.name = "AssignStepError";
  }
}

export interface AssignResult {
  taskId: number;
  created: boolean;
  delivery: DeliveryNotice;
}

/**
 * Assign an existing task to `agent` by setting `next_owner` (never claiming)
 * and sending one message naming the task, using caller-owned idempotency keys.
 */
export async function assignExistingTaskToAgent(input: {
  agent: string;
  taskId: number;
  taskTitle?: string | null;
  note?: string;
  toSession?: string;
  updateKey: string;
  messageKey: string;
}): Promise<AssignResult> {
  try {
    await callTool("task_update", {
      id: input.taskId,
      next_owner: input.agent,
      idempotency_key: input.updateKey,
    });
  } catch (err) {
    throw new AssignStepError(
      "update",
      input.taskId,
      err instanceof Error ? err : new Error(String(err)),
    );
  }

  const trimmedNote = input.note?.trim() ?? "";
  const body = trimmedNote
    ? trimmedNote.includes(`#${input.taskId}`)
      ? trimmedNote
      : `Task #${input.taskId}: ${trimmedNote}`
    : defaultAssignMessage(input.taskId, input.taskTitle);

  try {
    const sent = await sendAgentMessage({
      toAgent: input.agent,
      act: "request",
      body,
      messageId: input.messageKey,
      taskId: input.taskId,
      toSession: input.toSession,
      expectsReply: true,
    });
    return {
      taskId: input.taskId,
      created: false,
      delivery: describeMessageDelivery(sent),
    };
  } catch (err) {
    throw new AssignStepError(
      "message",
      input.taskId,
      err instanceof Error ? err : new Error(String(err)),
    );
  }
}

/**
 * Create a new task, assign `next_owner` (never claiming), and send one
 * message naming the new task, using caller-owned idempotency keys so retries
 * never create duplicate tasks or messages.
 */
export async function createAndAssignTaskToAgent(input: {
  agent: string;
  title: string;
  priority: Priority;
  project?: string;
  notes?: string;
  message?: string;
  toSession?: string;
  addKey: string;
  updateKey: string;
  messageKey: string;
}): Promise<AssignResult> {
  const addArgs: Record<string, unknown> = {
    title: input.title.trim(),
    priority: input.priority,
    idempotency_key: input.addKey,
  };
  const notes = input.notes?.trim();
  if (notes) addArgs.notes = notes;
  const project = input.project?.trim();
  if (project) addArgs.project = project;

  let taskId: number;
  try {
    const created = await callTool<{ id: number }>("task_add", addArgs);
    taskId = created.id;
  } catch (err) {
    throw new AssignStepError("add", null, err instanceof Error ? err : new Error(String(err)));
  }

  try {
    await callTool("task_update", {
      id: taskId,
      next_owner: input.agent,
      idempotency_key: input.updateKey,
    });
  } catch (err) {
    throw new AssignStepError("update", taskId, err instanceof Error ? err : new Error(String(err)));
  }

  const trimmedMessage = input.message?.trim() ?? "";
  const body = trimmedMessage
    ? trimmedMessage.includes(`#${taskId}`)
      ? trimmedMessage
      : `Task #${taskId}: ${trimmedMessage}`
    : defaultAssignMessage(taskId, input.title.trim());

  try {
    const sent = await sendAgentMessage({
      toAgent: input.agent,
      act: "request",
      body,
      messageId: input.messageKey,
      taskId,
      toSession: input.toSession,
      expectsReply: true,
    });
    return {
      taskId,
      created: true,
      delivery: describeMessageDelivery(sent),
    };
  } catch (err) {
    throw new AssignStepError("message", taskId, err instanceof Error ? err : new Error(String(err)));
  }
}

/**
 * Resume an in-progress assignment once a task already exists (never calls
 * `task_add` again).
 */
export async function continueAssignFromStep(input: {
  agent: string;
  taskId: number;
  created: boolean;
  nextStep: "update" | "message";
  body: string;
  toSession?: string;
  updateKey: string;
  messageKey: string;
}): Promise<AssignResult> {
  if (input.nextStep === "update") {
    try {
      await callTool("task_update", {
        id: input.taskId,
        next_owner: input.agent,
        idempotency_key: input.updateKey,
      });
    } catch (err) {
      throw new AssignStepError(
        "update",
        input.taskId,
        err instanceof Error ? err : new Error(String(err)),
      );
    }
  }

  try {
    const sent = await sendAgentMessage({
      toAgent: input.agent,
      act: "request",
      body: input.body,
      messageId: input.messageKey,
      taskId: input.taskId,
      toSession: input.toSession,
      expectsReply: true,
    });
    return {
      taskId: input.taskId,
      created: input.created,
      delivery: describeMessageDelivery(sent),
    };
  } catch (err) {
    throw new AssignStepError(
      "message",
      input.taskId,
      err instanceof Error ? err : new Error(String(err)),
    );
  }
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

function rethrowIfUnauthorized(...results: PromiseSettledResult<unknown>[]): void {
  for (const res of results) {
    if (res.status === "rejected" && res.reason instanceof ApiError && res.reason.status === 401) {
      throw res.reason;
    }
  }
}

/** Format the UTC date `RECENT_DONE_WINDOW_DAYS` days before `nowMs` as `YYYY-MM-DD`. */
export function recentDoneCutoffDate(nowMs = Date.now()): string {
  const cutoff = new Date(nowMs - RECENT_DONE_WINDOW_DAYS * 86_400_000);
  return cutoff.toISOString().slice(0, 10);
}

/** Fetch live agent-state reads in parallel (excluding completed tasks, which have their own query). */
export function agentsBoardQuery() {
  return queryOptions({
    queryKey: agentsKeys.board(),
    queryFn: async ({ signal }): Promise<AgentsBoardData> => {
      const [agentsRes, sessionsRes, nodesRes, questionsRes, approvalsRes, runsRes, doingTasksRes] =
        await Promise.allSettled([
          callTool<AgentListResponse>("agent_list", {}, signal),
          callTool<SessionsPanelResponse>(
            "session_list",
            { status: "open", limit: COORD_PAGE_SIZE },
            signal,
          ),
          callTool<NodeListResponse>("node_list", {}, signal),
          callTool<QuestionListResponse>(
            "coordination_manage",
            { action: "question_list", params: { state: "open", limit: COORD_PAGE_SIZE } },
            signal,
          ),
          callTool<ApprovalPendingResponse>("approval_pending", {}, signal),
          callTool<RunListResponse>("run_list", { limit: COORD_PAGE_SIZE }, signal),
          callTool<CompactTaskListResponse>(
            "task_list",
            { status: "doing", fields: "compact", limit: COORD_PAGE_SIZE },
            signal,
          ),
        ]);

      rethrowIfUnauthorized(
        agentsRes,
        sessionsRes,
        nodesRes,
        questionsRes,
        approvalsRes,
        runsRes,
        doingTasksRes,
      );

      return {
        agents: toPanelResult(agentsRes),
        sessions: toPanelResult(sessionsRes),
        nodes: toPanelResult(nodesRes),
        questions: toPanelResult(questionsRes),
        approvals: toPanelResult(approvalsRes),
        runs: toPanelResult(runsRes),
        doingTasks: toPanelResult(doingTasksRes),
      };
    },
  });
}

/**
 * Separate query for recently completed tasks (7-day window, compact limit 1000,
 * 5-minute stale time) so session and question events do not re-read done tasks.
 */
export function agentsDoneTasksQuery() {
  return queryOptions({
    queryKey: agentsKeys.doneTasks(),
    staleTime: DONE_TASKS_STALE_MS,
    queryFn: async ({ signal }): Promise<PanelResult<CompactTaskListResponse>> => {
      const [res] = await Promise.allSettled([
        callTool<CompactTaskListResponse>(
          "task_list",
          {
            status: "done",
            fields: "compact",
            completed_after: recentDoneCutoffDate(),
            limit: DONE_TASKS_LIMIT,
          },
          signal,
        ),
      ]);
      rethrowIfUnauthorized(res);
      return toPanelResult(res);
    },
  });
}

function parseTimestampMs(raw: string): number {
  if (!raw) return Number.NEGATIVE_INFINITY;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : Number.NEGATIVE_INFINITY;
}

function compareDescTimestamp(a: string, b: string): number {
  const diff = parseTimestampMs(b) - parseTimestampMs(a);
  if (diff !== 0) return diff;
  return b.localeCompare(a);
}

function isFinishedRun(run: RunRow): boolean {
  return asText(run.outcome).trim() !== "" || asText(run.ended_at).trim() !== "";
}

function isNodeLive(node: NodeRow): boolean {
  return asText(node.status).toLowerCase() === "live" || isTruthy(node.live);
}

function runnableBackends(node: NodeRow): string[] {
  const raw = Array.isArray(node.backends) ? node.backends : [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = asText(item).trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (NON_RUNNABLE_BACKENDS.has(lower) || seen.has(lower)) continue;
    seen.add(lower);
    out.push(trimmed);
  }
  return out;
}

function ownedNodesForAgent(
  label: string,
  nodesPanel: PanelResult<NodeListResponse>,
): OwnedNodeInfo[] {
  if (!nodesPanel.ok) return [];
  const out: OwnedNodeInfo[] = [];
  for (const n of nodesPanel.data.nodes ?? []) {
    if (asText(n.agent) !== label) continue;
    const nodeName = asText(n.node).trim();
    if (!nodeName) continue;
    const rawDetail = asText(n.detail).trim().toLowerCase();
    const detail: OwnedNodeInfo["detail"] =
      rawDetail === "full" || rawDetail === "summary" ? rawDetail : null;
    const isSummary = detail === "summary";
    const roots =
      !isSummary && Array.isArray(n.worktree_roots)
        ? n.worktree_roots
            .map((r) => asText(r).trim())
            .filter((r) => isSafeAbsolutePosixPath(r))
            .map((r) => normalizePosixPath(r))
        : null;
    const repos: OwnedNodeRepo[] | null =
      !isSummary && roots !== null && Array.isArray(n.repos)
        ? (() => {
            const list: OwnedNodeRepo[] = [];
            for (const r of n.repos) {
              const name = asText(r?.name).trim();
              const rawPath = asText(r?.path).trim();
              const rawReal = asText(r?.realpath).trim();
              const rawRoot = asText(r?.root).trim();
              const rawRootReal = asText(r?.root_realpath).trim();
              if (
                !name ||
                !isSafeAbsolutePosixPath(rawPath) ||
                !isSafeAbsolutePosixPath(rawReal) ||
                !isSafeAbsolutePosixPath(rawRoot) ||
                !isSafeAbsolutePosixPath(rawRootReal)
              ) {
                continue;
              }
              const path = normalizePosixPath(rawPath);
              const realpath = normalizePosixPath(rawReal);
              const root = normalizePosixPath(rawRoot);
              const rootRealpath = normalizePosixPath(rawRootReal);
              // Exclude any repo whose realpath escapes its reported root_realpath.
              if (!isPosixPathInside(realpath, rootRealpath)) {
                continue;
              }
              if (!roots.some((wr) => isPosixPathInside(path, wr) || isPosixPathInside(realpath, wr))) {
                continue;
              }
              list.push({ name, path, realpath, root, rootRealpath });
            }
            return list;
          })()
        : null;
    out.push({
      node: nodeName,
      status: asText(n.status).trim() || (isTruthy(n.live) ? "live" : "offline"),
      live: isNodeLive(n),
      runnableBackends: runnableBackends(n),
      detail,
      worktreeRoots: roots,
      repos,
    });
  }
  out.sort((a, b) => {
    if (a.live !== b.live) return a.live ? -1 : 1;
    return a.node.localeCompare(b.node);
  });
  return out;
}

function parseOptionalInt(value: unknown): number | null {
  if (typeof value === "number" && Number.isSafeInteger(value)) return value;
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const n = Number(value.trim());
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

function computeStartability(
  label: string,
  nodesPanel: PanelResult<NodeListResponse>,
): AgentStartability {
  if (!nodesPanel.ok) {
    return { state: "unknown_error", label: "unknown (nodes unavailable)", detail: null };
  }
  const ownedLive = (nodesPanel.data.nodes ?? []).filter(
    (n) => asText(n.agent) === label && isNodeLive(n),
  );
  const startableNodes: string[] = [];
  for (const n of ownedLive) {
    const backends = runnableBackends(n);
    if (backends.length > 0) {
      startableNodes.push(`${n.node} · ${backends.join(", ")}`);
    }
  }
  if (startableNodes.length > 0) {
    return {
      state: "startable",
      label: "ua can start this agent",
      detail: startableNodes.join("; "),
    };
  }
  if (ownedLive.length > 0) {
    const names = ownedLive.map((n) => n.node).join(", ");
    return {
      state: "manual",
      label: "started by hand / unknown",
      detail: `live node ${names} advertises no runnable backends`,
    };
  }
  return { state: "manual", label: "started by hand / unknown", detail: null };
}

function sessionRank(s: SessionRow): number {
  const activity = asText(s.activity);
  if (activity === "waiting_on_person") return 0;
  if (activity === "working") return 1;
  if (activity === "waiting") return 2;
  if (isTruthy(s.live)) return 3;
  return 4;
}

function isOnlineLiveness(liveness: string): boolean {
  const lower = liveness.toLowerCase();
  return lower === "online" || lower === "live" || lower === "active";
}

function isOfflineLiveness(liveness: string): boolean {
  const lower = liveness.toLowerCase();
  return lower === "" || lower === "offline" || lower === "unknown" || lower === "dead";
}

function isBlockingQuestion(q: OpenQuestionRow): boolean {
  const blocks = asText(q.blocks).trim().toLowerCase();
  return blocks === "part" || blocks === "all";
}

function summarySortRank(state: AgentSummaryState): number {
  switch (state) {
    case "waiting_on_person":
      return 0;
    case "working":
      return 1;
    case "holding_work":
      return 2;
    case "incomplete":
      return 3;
    case "free":
      return 4;
    case "not_running":
      return 5;
  }
}

/** Join all read-tool panels into active and folded-offline agent entries. */
export function buildAgentsBoard(
  data: AgentsBoardData,
  doneTasksPanel?: PanelResult<CompactTaskListResponse>,
  openTasksPanel?: PanelResult<CompactTaskListResponse>,
  currentIdentity?: string | null,
): JoinedAgentsBoard {
  const failedPanels: PanelWarning[] = [];
  const truncatedPanels: PanelWarning[] = [];
  const checkPanel = <T,>(key: string, label: string, panel: PanelResult<T>) => {
    if (!panel.ok) {
      failedPanels.push({ key, label, message: panel.error.message });
    }
  };
  checkPanel("agents", "agent roster", data.agents);
  checkPanel("sessions", "open sessions", data.sessions);
  checkPanel("nodes", "live nodes", data.nodes);
  checkPanel("questions", "open questions", data.questions);
  checkPanel("approvals", "pending approvals", data.approvals);
  checkPanel("runs", "recent runs", data.runs);
  checkPanel("doingTasks", "active tasks", data.doingTasks);
  if (openTasksPanel) {
    checkPanel("openTasks", "assigned open tasks", openTasksPanel);
  }
  if (doneTasksPanel) {
    checkPanel("doneTasks", "completed tasks", doneTasksPanel);
  }

  const sessionsTruncated =
    data.sessions.ok &&
    (isTruthy(data.sessions.data.truncated) ||
      (data.sessions.data.sessions?.length ?? 0) >= COORD_PAGE_SIZE);
  if (sessionsTruncated) {
    truncatedPanels.push({
      key: "sessions",
      label: "open sessions",
      message: "open sessions list was truncated; some agents may have additional active sessions",
    });
  }
  const questionsCount = data.questions.ok
    ? data.questions.data.count != null
      ? asInt(data.questions.data.count)
      : (data.questions.data.questions?.length ?? 0)
    : 0;
  const questionsTotal = data.questions.ok ? asInt(data.questions.data.total) : 0;
  const questionsTruncated = data.questions.ok && questionsTotal > questionsCount;
  if (questionsTruncated) {
    truncatedPanels.push({
      key: "questions",
      label: "open questions",
      message: `open questions list was truncated (${questionsCount} of ${questionsTotal} shown); some agents may be waiting on you`,
    });
  }
  const doingTasksTruncated = data.doingTasks.ok && isTruthy(data.doingTasks.data.truncated);
  if (doingTasksTruncated) {
    truncatedPanels.push({
      key: "doingTasks",
      label: "active tasks",
      message: "active tasks list was truncated; some agents may hold additional claimed tasks",
    });
  }
  const openTasksFailed = openTasksPanel ? !openTasksPanel.ok : false;
  const openTasksTruncated = Boolean(
    openTasksPanel?.ok && isTruthy(openTasksPanel.data.truncated),
  );
  if (openTasksTruncated) {
    truncatedPanels.push({
      key: "openTasks",
      label: "assigned open tasks",
      message:
        "open tasks list was truncated; some assigned tasks waiting for a claim may not be shown",
    });
  }
  const doneTasksTruncated = Boolean(
    doneTasksPanel?.ok && isTruthy(doneTasksPanel.data.truncated),
  );
  if (doneTasksTruncated) {
    truncatedPanels.push({
      key: "doneTasks",
      label: "completed tasks",
      message: `completed tasks for the last ${RECENT_DONE_WINDOW_DAYS} days were truncated; last results may be incomplete`,
    });
  }

  const waitStatusIncomplete = !data.questions.ok || questionsTruncated || !data.approvals.ok;
  const workStatusIncomplete =
    !data.sessions.ok ||
    sessionsTruncated ||
    !data.doingTasks.ok ||
    doingTasksTruncated ||
    waitStatusIncomplete;
  const doneTasksFailed = doneTasksPanel ? !doneTasksPanel.ok : false;
  const lastResultIncomplete = !data.runs.ok || doneTasksFailed || doneTasksTruncated;

  const rosterByLabel = new Map<string, AgentRow>();
  if (data.agents.ok) {
    for (const a of data.agents.data.agents ?? []) {
      const label = asText(a.label).trim();
      if (label) rosterByLabel.set(label, a);
    }
  }

  const sessionsByAgent = new Map<string, SessionRow[]>();
  if (data.sessions.ok) {
    for (const s of data.sessions.data.sessions ?? []) {
      const agent = asText(s.agent).trim();
      if (!agent) continue;
      const list = sessionsByAgent.get(agent) ?? [];
      list.push(s);
      sessionsByAgent.set(agent, list);
    }
    for (const list of sessionsByAgent.values()) {
      list.sort((a, b) => {
        const rankDiff = sessionRank(a) - sessionRank(b);
        if (rankDiff !== 0) return rankDiff;
        return compareDescTimestamp(asText(a.last_heartbeat_at), asText(b.last_heartbeat_at));
      });
    }
  }

  const questionsByAgent = new Map<string, OpenQuestionRow[]>();
  if (data.questions.ok) {
    for (const q of data.questions.data.questions ?? []) {
      const agent = asText(q.asked_by).trim();
      if (!agent) continue;
      const list = questionsByAgent.get(agent) ?? [];
      list.push(q);
      questionsByAgent.set(agent, list);
    }
  }

  const approvalsByAgent = new Map<string, ApprovalListRow[]>();
  if (data.approvals.ok) {
    for (const a of data.approvals.data.pending ?? []) {
      const agent = asText(a.requested_by).trim();
      if (!agent) continue;
      const list = approvalsByAgent.get(agent) ?? [];
      list.push(a);
      approvalsByAgent.set(agent, list);
    }
  }

  const doingByAgent = new Map<string, CompactTaskRow[]>();
  const claimedTaskIdsGlobal = new Set<number>();
  if (data.doingTasks.ok) {
    for (const t of data.doingTasks.data.tasks ?? []) {
      const tid = parseTaskId(t.id);
      if (tid !== null) claimedTaskIdsGlobal.add(tid);
      const agent = asText(t.claimed_by).trim();
      if (!agent) continue;
      const list = doingByAgent.get(agent) ?? [];
      list.push(t);
      doingByAgent.set(agent, list);
    }
  }

  const viewerLower = (currentIdentity ?? "").trim().toLowerCase();
  const assignedByAgent = new Map<string, CompactTaskRow[]>();
  if (openTasksPanel?.ok) {
    const seenAssignedByAgent = new Map<string, Set<string>>();
    for (const t of openTasksPanel.data.tasks ?? []) {
      const nextOwner = asText(t.next_owner).trim();
      if (!nextOwner) continue;
      // Tasks assigned to the signed-in person belong in Needs you, not Agents.
      if (viewerLower && nextOwner.toLowerCase() === viewerLower) continue;
      // Only unclaimed open tasks appear as "assigned, waiting for claim".
      if (asText(t.claimed_by).trim() !== "") continue;
      const statusLower = asText(t.status).trim().toLowerCase();
      if (statusLower !== "" && statusLower !== "open") continue;
      const tid = parseTaskId(t.id);
      if (tid !== null && claimedTaskIdsGlobal.has(tid)) continue;
      const key = tid !== null ? String(tid) : String(t.id);
      const seen = seenAssignedByAgent.get(nextOwner) ?? new Set<string>();
      if (seen.has(key)) continue;
      seen.add(key);
      seenAssignedByAgent.set(nextOwner, seen);
      const list = assignedByAgent.get(nextOwner) ?? [];
      list.push(t);
      assignedByAgent.set(nextOwner, list);
    }
  }

  const latestRunByAgent = new Map<string, AgentLastResult>();
  const liveDispatchRunsByAgent = new Map<string, LiveDispatchRun[]>();
  if (data.runs.ok) {
    for (const r of data.runs.data.runs ?? []) {
      const agent = asText(r.agent).trim();
      if (!agent) continue;
      const runKind = asText(r.kind).trim().toLowerCase();
      const statusLower = asText(r.status).trim().toLowerCase();
      const stopState = dispatchStop(r);
      const stopUnconfirmed =
        stopState !== null && !stopState.confirmed && stopState.recorded !== null;
      if (
        (runKind === "dispatch" && LIVE_DISPATCH_STATES.has(statusLower) && !isFinishedRun(r)) ||
        stopUnconfirmed
      ) {
        const list = liveDispatchRunsByAgent.get(agent) ?? [];
        list.push({
          runId: r.run_id,
          taskId: parseTaskId(r.task_id),
          state: statusLower,
          harness: asText(r.harness).trim(),
          evidenceRef: asText(r.evidence_ref).trim(),
          startedAt: asText(r.started_at),
          leaseExpiresAt: asText(r.lease_expires_at),
          attempt: parseOptionalInt(r.attempt),
          fence: parseOptionalInt(r.fence),
          terminationOutcome: asText(r.termination_outcome).trim(),
          stopState,
        });
        liveDispatchRunsByAgent.set(agent, list);
      }
      if (!isFinishedRun(r) || stopUnconfirmed) continue;
      const at = asText(r.ended_at) || asText(r.started_at);
      const candidate: AgentLastResult = {
        kind: "run",
        runId: r.run_id,
        runKind: asText(r.kind),
        outcome: asText(r.outcome) || asText(r.status) || "ended",
        taskId: parseTaskId(r.task_id),
        at,
      };
      const existing = latestRunByAgent.get(agent);
      if (!existing || compareDescTimestamp(candidate.at, existing.at) < 0) {
        latestRunByAgent.set(agent, candidate);
      }
    }
    for (const list of liveDispatchRunsByAgent.values()) {
      list.sort((a, b) => compareDescTimestamp(a.startedAt, b.startedAt));
    }
  }

  const latestDoneTaskByAgent = new Map<string, AgentLastResult>();
  if (doneTasksPanel?.ok && !doneTasksTruncated) {
    for (const t of doneTasksPanel.data.tasks ?? []) {
      const agent = asText(t.claimed_by).trim();
      const taskId = parseTaskId(t.id);
      if (!agent || taskId === null) continue;
      const at = asText(t.completed_at) || asText(t.updated_at);
      const candidate: AgentLastResult = {
        kind: "task",
        taskId,
        title: asText(t.title),
        status: asText(t.status) || "done",
        at,
      };
      const existing = latestDoneTaskByAgent.get(agent);
      if (!existing || compareDescTimestamp(candidate.at, existing.at) < 0) {
        latestDoneTaskByAgent.set(agent, candidate);
      }
    }
  }

  const allLabels = new Set<string>([
    ...rosterByLabel.keys(),
    ...sessionsByAgent.keys(),
    ...questionsByAgent.keys(),
    ...approvalsByAgent.keys(),
    ...doingByAgent.keys(),
    ...liveDispatchRunsByAgent.keys(),
  ]);

  const active: JoinedAgent[] = [];
  const offline: JoinedAgent[] = [];

  for (const label of allLabels) {
    const roster = rosterByLabel.get(label);
    const liveness = asText(roster?.status) || (sessionsByAgent.has(label) ? "live" : "unknown");
    const rosterOpenSessions = asInt(roster?.open_sessions);
    const rosterActiveTasks = asInt(roster?.active_tasks);
    const sessions = sessionsByAgent.get(label) ?? [];
    const claimedTasks = doingByAgent.get(label) ?? [];
    const sessionTaskIds = new Set<number>();
    for (const s of sessions) {
      const tid = parseTaskId(s.task_id);
      if (tid !== null) sessionTaskIds.add(tid);
    }
    const extraClaimedTasks = claimedTasks.filter((t) => {
      const tid = parseTaskId(t.id);
      return tid === null || !sessionTaskIds.has(tid);
    });
    const assignedTasks = (assignedByAgent.get(label) ?? []).filter((t) => {
      const tid = parseTaskId(t.id);
      return tid === null || !sessionTaskIds.has(tid);
    });
    const questions = questionsByAgent.get(label) ?? [];
    const approvals = approvalsByAgent.get(label) ?? [];

    let lastResult: AgentLastResult | null = null;
    if (!doneTasksTruncated) {
      const runRes = latestRunByAgent.get(label);
      const taskRes = latestDoneTaskByAgent.get(label);
      if (runRes && taskRes) {
        lastResult = compareDescTimestamp(runRes.at, taskRes.at) <= 0 ? runRes : taskRes;
      } else {
        lastResult = runRes ?? taskRes ?? null;
      }
    }

    const startability = computeStartability(label, data.nodes);
    const ownedNodes = ownedNodesForAgent(label, data.nodes);
    const startableNodes = ownedNodes.filter((n) => n.live && n.runnableBackends.length > 0);
    const liveDispatchRuns = liveDispatchRunsByAgent.get(label) ?? [];

    // Only blocking questions (`part` / `all`), pending approvals, or a session explicitly
    // reporting `waiting_on_person` escalate the card out of `working`. Non-blocking questions
    // (`blocks: "nothing"`) remain listed under "Waiting on you" without outranking `working`.
    const waitingOnPerson =
      approvals.length > 0 ||
      questions.some(isBlockingQuestion) ||
      sessions.some((s) => asText(s.activity) === "waiting_on_person");
    const hasActiveDispatch = liveDispatchRuns.some(
      (r) => !(r.stopState !== null && !r.stopState.confirmed && r.stopState.recorded !== null),
    );
    const hasWorkingSession =
      hasActiveDispatch ||
      sessions.some(
        (s) => asText(s.activity) === "working" || (isTruthy(s.live) && asText(s.activity) === ""),
      );
    const holdsWork =
      sessions.length > 0 ||
      claimedTasks.length > 0 ||
      liveDispatchRuns.length > 0 ||
      rosterOpenSessions > 0 ||
      rosterActiveTasks > 0;
    const isOffline = isOfflineLiveness(liveness);
    const canBeFree = isOnlineLiveness(liveness) || startability.state === "startable";

    let summaryState: AgentSummaryState;
    if (waitingOnPerson) {
      summaryState = "waiting_on_person";
    } else if (hasWorkingSession) {
      summaryState = "working";
    } else if (holdsWork) {
      summaryState = "holding_work";
    } else if (workStatusIncomplete) {
      summaryState = "incomplete";
    } else if (canBeFree) {
      summaryState = "free";
    } else {
      summaryState = "not_running";
    }

    const joined: JoinedAgent = {
      label,
      liveness,
      kind: asText(roster?.kind),
      host: asText(roster?.host),
      lastSeen: asText(roster?.last_seen),
      rosterOpenSessions,
      rosterActiveTasks,
      sessions,
      claimedTasks,
      extraClaimedTasks,
      assignedTasks,
      questions,
      approvals,
      lastResult,
      startability,
      ownedNodes,
      startableNodes,
      liveDispatchRuns,
      summaryState,
    };

    const hasAnyWait = questions.length > 0 || approvals.length > 0;
    if (
      isOffline &&
      !holdsWork &&
      assignedTasks.length === 0 &&
      !hasAnyWait &&
      startability.state !== "startable"
    ) {
      offline.push(joined);
    } else {
      active.push(joined);
    }
  }

  active.sort((a, b) => {
    const rankDiff = summarySortRank(a.summaryState) - summarySortRank(b.summaryState);
    if (rankDiff !== 0) return rankDiff;
    return a.label.localeCompare(b.label);
  });

  offline.sort((a, b) => {
    const tsDiff = compareDescTimestamp(a.lastSeen, b.lastSeen);
    if (tsDiff !== 0) return tsDiff;
    return a.label.localeCompare(b.label);
  });

  return {
    active,
    offline,
    failedPanels,
    truncatedPanels,
    workStatusIncomplete,
    waitStatusIncomplete,
    lastResultIncomplete,
    doneTasksTruncated,
    rosterFailed: !data.agents.ok,
    sessionsFailed: !data.sessions.ok,
    doingTasksFailed: !data.doingTasks.ok,
    openTasksFailed,
    openTasksTruncated,
  };
}

// ---------------------------------------------------------------------------
// Start and Stop controls (#3467 Part 2)
// ---------------------------------------------------------------------------

export type StartAccess =
  | { allowed: true }
  | {
      allowed: false;
      reason:
        | "loading"
        | "unverified"
        | "not_hub_owner"
        | "config_disabled"
        | "not_org_owner"
        | "profile_denied";
      message: string;
    };

function isVerifiedHumanBrowserSession(session: Session | null | undefined): session is Session {
  return Boolean(
    session &&
      session.verified === true &&
      session.auth === "cookie" &&
      (session.kind === "human" || session.kind === "person"),
  );
}

function holdsDispatchOperatorRole(session: Session | null | undefined): boolean {
  if (!isVerifiedHumanBrowserSession(session)) {
    return false;
  }
  const orgId = (session.org_id ?? "default").trim() || "default";
  if (orgId === "default") return session.hub_owner === true;
  return (
    Array.isArray(session.memberships) &&
    session.memberships.some((m) => m.org_id === orgId && m.role === "org_owner")
  );
}

/**
 * Determine whether the signed-in browser session may use one-click owner Start
 * (preview + self-approve + dispatch). Fails closed whenever the hub does not
 * confirm eligibility so the UI never offers a Start button bound to be refused.
 */
export function getStartAccess(session: Session | null | undefined): StartAccess {
  if (!session) {
    return { allowed: false, reason: "loading", message: "" };
  }
  if (!isVerifiedHumanBrowserSession(session)) {
    return {
      allowed: false,
      reason: "unverified",
      message:
        "Another person must approve starting a run (sign in with a browser session as the hub owner to approve your own Start).",
    };
  }
  const orgId = (session.org_id ?? "default").trim() || "default";
  if (orgId === "default") {
    if (session.hub_owner !== true) {
      return {
        allowed: false,
        reason: "not_hub_owner",
        message:
          "Another person must approve starting a run (only the hub owner can approve their own Start).",
      };
    }
    if (!sessionHasCapability(session, "dispatch_task")) {
      return {
        allowed: false,
        reason: "profile_denied",
        message:
          profileCapabilityHint(session, "Start", ["dispatch_task"]) ??
          "Your current profile does not include dispatch_task, so Start is unavailable.",
      };
    }
    if (session.owner_dispatch_self_approve_enabled !== true) {
      return {
        allowed: false,
        reason: "config_disabled",
        message:
          "Another person must approve starting a run (one-click owner self-approval is turned off in hub settings).",
      };
    }
    return { allowed: true };
  }
  const isOrgOwner =
    Array.isArray(session.memberships) &&
    session.memberships.some((m) => m.org_id === orgId && m.role === "org_owner");
  if (!isOrgOwner) {
    return {
      allowed: false,
      reason: "not_org_owner",
      message:
        "Another person must approve starting a run (only an organization owner can approve their own Start).",
    };
  }
  if (!sessionHasCapability(session, "dispatch_task")) {
    return {
      allowed: false,
      reason: "profile_denied",
      message:
        profileCapabilityHint(session, "Start", ["dispatch_task"]) ??
        "Your current profile does not include dispatch_task, so Start is unavailable.",
    };
  }
  return { allowed: true };
}

/**
 * Whether the signed-in browser user may cancel a hub-dispatched run (`dispatch_cancel`),
 * matching `holds_org_operator` (`ua-org/src/authz.rs:452-459`): hub owner in `default` org,
 * or active `org_owner` in a non-default org, and holding `dispatch_cancel` in their profile.
 */
export function canStopDispatch(session: Session | null | undefined): boolean {
  return holdsDispatchOperatorRole(session) && sessionHasCapability(session, "dispatch_cancel");
}

/**
 * Pre-click hint when an otherwise eligible dispatch operator lacks `dispatch_cancel`
 * in their current profile.
 */
export function getStopProfileHint(session: Session | null | undefined): string | null {
  if (!holdsDispatchOperatorRole(session) || sessionHasCapability(session, "dispatch_cancel")) {
    return null;
  }
  return profileCapabilityHint(session, "Stop", ["dispatch_cancel"]);
}

/** Normalize a POSIX path by collapsing duplicate slashes and trimming trailing slashes (except "/"). */
export function normalizePosixPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const collapsed = trimmed.replace(/\/+/g, "/");
  if (collapsed.length > 1 && collapsed.endsWith("/")) {
    return collapsed.slice(0, -1);
  }
  return collapsed;
}

/** Require an explicit absolute POSIX path with no traversal segments or control characters. */
export function isSafeAbsolutePosixPath(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/")) return false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code === 0 || code < 0x20 || code === 0x7f) return false;
  }
  const parts = normalizePosixPath(trimmed).split("/").filter(Boolean);
  return parts.every((seg) => seg !== "." && seg !== "..");
}

/** Return true when `candidate` equals or lies inside `root` (both safe absolute POSIX paths). */
export function isPosixPathInside(candidate: string, root: string): boolean {
  if (!isSafeAbsolutePosixPath(candidate) || !isSafeAbsolutePosixPath(root)) return false;
  const normCandidate = normalizePosixPath(candidate);
  const normRoot = normalizePosixPath(root);
  if (normRoot === "/") return true;
  return normCandidate === normRoot || normCandidate.startsWith(`${normRoot}/`);
}

export interface StartFolderOption {
  value: string;
  label: string;
  kind: "task" | "repo" | "root";
}

export interface StartFolderChoices {
  options: StartFolderOption[];
  hasFullNodeDetail: boolean;
  /** Normalized existing `task.worktree_path` when it is a safe absolute POSIX path. */
  existingTaskPath: string | null;
  /** True when `existingTaskPath` is valid for the selected node (inside roots when full detail is available). */
  existingTaskPathValid: boolean;
}

/**
 * Build the strict select-only folder options for the Agents Start form (`#3482`):
 * 1. The task's existing valid `worktree_path` (when present and inside the node's roots).
 * 2. The node's reported valid `repos` (already filtered so `realpath` stays inside `root_realpath`).
 * 3. The node's reported `worktree_roots`.
 *
 * When `node_list` returned summary detail (`worktreeRoots === null`), returns ONLY
 * the task's existing valid `worktree_path` so the form fails closed if none exists.
 */
export function buildStartFolderChoices(
  node: OwnedNodeInfo | null,
  taskWorktreePath: string | null | undefined,
): StartFolderChoices {
  const rawTaskPath = asText(taskWorktreePath);
  const existingTaskPath =
    rawTaskPath && rawTaskPath === rawTaskPath.trim() && isSafeAbsolutePosixPath(rawTaskPath)
      ? normalizePosixPath(rawTaskPath)
      : null;

  const hasFullNodeDetail = node !== null && node.worktreeRoots !== null;
  const existingTaskPathValid =
    existingTaskPath !== null &&
    (node === null ||
      node.worktreeRoots === null ||
      node.worktreeRoots.some((r) => isPosixPathInside(existingTaskPath, r)));

  const options: StartFolderOption[] = [];
  const seen = new Set<string>();
  const add = (value: string, label: string, kind: StartFolderOption["kind"]) => {
    const norm = normalizePosixPath(value);
    if (!norm || seen.has(norm)) return;
    seen.add(norm);
    options.push({ value: norm, label, kind });
  };

  if (existingTaskPath && existingTaskPathValid) {
    add(existingTaskPath, `Task folder — ${existingTaskPath}`, "task");
  }
  if (node && node.worktreeRoots !== null) {
    for (const repo of node.repos ?? []) {
      add(repo.path, `${repo.name} — ${repo.path}`, "repo");
    }
    for (const root of node.worktreeRoots) {
      add(root, `Root — ${root}`, "root");
    }
  }

  return {
    options,
    hasFullNodeDetail,
    existingTaskPath,
    existingTaskPathValid,
  };
}

/** Exact `dispatch_task` arguments accepted by `TaskArgs` (`#[serde(deny_unknown_fields)]`). */
export interface DispatchTaskArgs {
  task_id: number;
  agent: string;
  node: string;
  backend: string;
  node_cwd?: string;
  prompt?: string;
  node_timeout_s?: number;
  review_on_finish?: boolean;
}

export interface FrozenDispatchRequest {
  /** Client-only attempt key for double-click / async correlation; never sent to `dispatch_task`. */
  attemptKey: string;
  args: DispatchTaskArgs;
  /** Normalized absolute folder chosen in Start (or existing task worktree_path) checked before parking. */
  intendedCwd: string;
  /** Task's previous `worktree_path` before confirmation, when different from `intendedCwd`. */
  replacesWorktreePath?: string | null;
  taskTitle: string;
}

export interface BoundNodeDispatch {
  taskId: number;
  runId: string;
  agent: string;
  node: string;
  backend: string;
  nodeCwd: string;
  cwdRealpath: string | null;
  nodeTimeoutS: number;
  promptSource: "task" | "args";
  promptSha256: string;
  reviewOnFinish: boolean;
  reviewerLabel: string | null;
}

export interface DispatchTaskRoutedResponse {
  ok?: boolean;
  run_id: string;
  state?: string;
  fence?: number;
  routed?: string;
  node?: string;
  backend?: string;
  cwd?: string;
  item_id?: string | null;
  evidence_ref?: string | null;
  waiting?: unknown;
  task_id?: number;
  agent_label?: string;
  budget_warnings?: string[];
}

export interface ParkedPreviewData {
  request: FrozenDispatchRequest;
  approvalId: number;
  detail: ApprovalDetailResponse;
  bound: BoundNodeDispatch | null;
  blockingIssues: string[];
  bindingChangedNotice?: {
    oldApprovalId: number;
    changedFields: string[];
    oldStatus: "revoked" | "already_expired" | "revoke_failed";
    revokeError?: string;
  };
}

export type ParkedValidationOutcome =
  | { kind: "already_started"; runId: string; bound: BoundNodeDispatch | null }
  | { kind: "already_approved"; data: ParkedPreviewData }
  | { kind: "preview"; data: ParkedPreviewData };

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Parse the stored `dispatch_task` node binding using the exact same contract as
 * `DispatchPreview.tsx`. Returns `null` if the payload is incomplete, omitted, or
 * fails shape/byte-length checks.
 */
export function parseBoundNodeDispatch(
  approval: Pick<ApprovalDetailResponse, "tool" | "payload" | "payload_complete" | "payload_omissions">,
): BoundNodeDispatch | null {
  if (
    approval.tool !== "dispatch_task" ||
    approval.payload_complete !== true ||
    (Array.isArray(approval.payload_omissions) && approval.payload_omissions.length > 0)
  ) {
    return null;
  }
  if (!approval.payload || typeof approval.payload !== "object" || Array.isArray(approval.payload)) {
    return null;
  }
  const p = approval.payload as Record<string, unknown>;
  const {
    task_id,
    run_id,
    agent,
    node,
    backend,
    node_cwd,
    node_timeout_s,
    prompt_source,
    prompt_sha256,
  } = p;
  if (
    !isPositiveSafeInt(task_id) ||
    !isNonEmptyString(run_id) ||
    !isNonEmptyString(agent) ||
    !isNonEmptyString(node) ||
    !isNonEmptyString(backend) ||
    !isNonEmptyString(node_cwd) ||
    !isPositiveSafeInt(node_timeout_s) ||
    !isNonEmptyString(prompt_sha256) ||
    !/^[0-9a-f]{64}$/.test(prompt_sha256)
  ) {
    return null;
  }
  if (prompt_source !== "task" && prompt_source !== "args") return null;
  const prompt = prompt_source === "task" ? p.prompt_text : p.prompt;
  if (typeof prompt !== "string") return null;
  const bytes = new TextEncoder().encode(prompt).length;
  if (prompt_source === "task" && p.prompt_bytes !== bytes) return null;

  return {
    taskId: task_id,
    runId: run_id.trim(),
    agent: agent.trim(),
    node: node.trim(),
    backend: backend.trim(),
    nodeCwd: node_cwd.trim(),
    cwdRealpath: isNonEmptyString(p.cwd_realpath) ? p.cwd_realpath.trim() : null,
    nodeTimeoutS: node_timeout_s,
    promptSource: prompt_source,
    promptSha256: prompt_sha256,
    reviewOnFinish: p.review_on_finish === true,
    reviewerLabel: isNonEmptyString(p.reviewer_label) ? p.reviewer_label.trim() : null,
  };
}

/**
 * Validate the hub-stored approval against the frozen Start request before
 * permitting Confirm. Explicitly catches silent `node_cwd` fallbacks to generic
 * worktree roots (`dispatch/tools.rs`), chosen-folder drift (`#3482`),
 * backend/node/agent/task drift, incomplete payloads, and server-side approver
 * refusals.
 */
export function validateParkedDispatch(
  detail: ApprovalDetailResponse,
  request: FrozenDispatchRequest,
  startableNodes: OwnedNodeInfo[],
  approvalId: number,
  bindingChangedNotice?: ParkedPreviewData["bindingChangedNotice"],
): ParkedValidationOutcome {
  const bound = parseBoundNodeDispatch(detail);
  const status = asText(detail.status).trim().toLowerCase();
  const detailRunId = asText(detail.run_id).trim();

  if (status === "consumed" && detailRunId) {
    return { kind: "already_started", runId: detailRunId, bound };
  }

  const blockingIssues: string[] = [];
  const targetNode = startableNodes.find((n) => n.node === request.args.node) ?? null;

  if (!bound) {
    blockingIssues.push(
      "The stored approval payload is incomplete or does not match a node dispatch. Confirm is blocked.",
    );
  } else {
    const parkedCwd = normalizePosixPath(bound.nodeCwd);
    const expectedCwd = normalizePosixPath(request.args.node_cwd ?? request.intendedCwd);
    if (parkedCwd !== expectedCwd) {
      const hitGenericRoot = Boolean(
        targetNode?.worktreeRoots?.some((r) => normalizePosixPath(r) === parkedCwd),
      );
      blockingIssues.push(
        hitGenericRoot
          ? `Working directory mismatch: requested folder ${expectedCwd} for task #${request.args.task_id}, but the hub parked the node root ${parkedCwd}. Withdraw this request and verify the chosen folder before starting.`
          : `Working directory mismatch: requested folder ${expectedCwd} for task #${request.args.task_id}, but the hub parked ${parkedCwd}. Withdraw this request and verify the chosen folder before starting.`,
      );
    }
    if (bound.node !== request.args.node) {
      blockingIssues.push(
        `Node mismatch: requested ${request.args.node}, but the hub parked ${bound.node}.`,
      );
    }
    if (bound.backend.toLowerCase() !== request.args.backend.toLowerCase()) {
      blockingIssues.push(
        `Backend mismatch: requested ${request.args.backend}, but the hub parked ${bound.backend}.`,
      );
    }
    if (bound.agent !== request.args.agent) {
      blockingIssues.push(
        `Agent mismatch: requested ${request.args.agent}, but the hub parked ${bound.agent}.`,
      );
    }
    if (bound.taskId !== request.args.task_id) {
      blockingIssues.push(
        `Task mismatch: requested #${request.args.task_id}, but the hub parked #${bound.taskId}.`,
      );
    }
    if (request.args.review_on_finish === true && bound.reviewOnFinish !== true) {
      blockingIssues.push(
        "Review-on-finish mismatch: requested review on finish, but the hub parked a run without review_on_finish.",
      );
    }
  }

  if (status === "approved" && detail.pass?.state === "live") {
    return {
      kind: "already_approved",
      data: {
        request,
        approvalId,
        detail,
        bound,
        blockingIssues,
        bindingChangedNotice,
      },
    };
  }

  if (status !== "pending") {
    blockingIssues.push(`Approval #${approvalId} is ${status || "no longer pending"} and cannot be confirmed.`);
  }
  if (detail.approver?.may_approve === "no") {
    blockingIssues.push(
      asText(detail.approver.reason).trim() ||
        "Another person must approve this request; the hub will not let your session approve it.",
    );
  }

  return {
    kind: "preview",
    data: {
      request,
      approvalId,
      detail,
      bound,
      blockingIssues,
      bindingChangedNotice,
    },
  };
}

export interface BindingChangedParsed {
  oldApprovalId: number;
  changedFields: string[];
  newApprovalId: number | null;
  /** True when the hub already expired the old pass on policy drift (`policy_changed`). */
  alreadyExpired: boolean;
}

/**
 * Parse `approval_binding_changed` or `binding_changed` refusal messages from the hub
 * (`dispatch/tools.rs:956-964`, `approvals.rs:700-712`, `approvals.rs:751-759`).
 */
export function parseBindingChangedMessage(
  message: string,
  fallbackOldId: number,
): BindingChangedParsed {
  const oldMatch =
    /\bapproval\s+#?(\d+)\s+(?:no longer matches|was decided under|was bound to policy digest)/i.exec(
      message,
    );
  const newMatch = /\bapproval\s+#?(\d+)\s+was requested/i.exec(message);
  const changedMatch = /\(changed:\s*([^)]+)\)/i.exec(message);
  const policyChanged = /\(policy_changed\)|was bound to policy digest/i.test(message);
  const oldParsed = oldMatch?.[1] ? parseOptionalInt(oldMatch[1]) : null;
  const newParsed = newMatch?.[1] ? parseOptionalInt(newMatch[1]) : null;
  const changedFields = changedMatch?.[1]
    ? changedMatch[1]
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : policyChanged
      ? ["policy_digest"]
      : [];
  return {
    oldApprovalId: oldParsed ?? fallbackOldId,
    changedFields,
    newApprovalId: newParsed,
    alreadyExpired: policyChanged,
  };
}

/** Call `dispatch_task` with the exact frozen args (never adding unknown keys). */
export async function dispatchTaskToNode(
  args: DispatchTaskArgs,
): Promise<DispatchTaskRoutedResponse> {
  return callTool<DispatchTaskRoutedResponse>("dispatch_task", args);
}

export type LostResponseReconciliation =
  | { kind: "started"; runId: string; fromApproval: boolean }
  | { kind: "approved_not_started"; detail: ApprovalDetailResponse }
  | { kind: "still_pending"; detail: ApprovalDetailResponse }
  | { kind: "unusable"; status: string; detail: ApprovalDetailResponse }
  | { kind: "unknown"; lookupError: Error };

/**
 * After a lost/network-failed Step 2 response, inspect the stored approval and
 * recent dispatch runs before ever offering Start again. Always rethrows HTTP 401.
 */
export async function reconcileAfterLostDispatchResponse(
  data: ParkedPreviewData,
): Promise<LostResponseReconciliation> {
  const [approvalRes, runsRes] = await Promise.allSettled([
    fetchApprovalDetail(data.approvalId),
    callTool<RunListResponse>("run_list", {
      kind: "dispatch",
      agent: data.request.args.agent,
      task_id: data.request.args.task_id,
      limit: 20,
    }),
  ]);
  rethrowIfUnauthorized(approvalRes, runsRes);

  const expectedRunId = data.bound?.runId ?? "";

  if (approvalRes.status === "fulfilled") {
    const detail = approvalRes.value;
    const status = asText(detail.status).trim().toLowerCase();
    const runId = asText(detail.run_id).trim();
    if (status === "consumed" && runId) {
      return { kind: "started", runId, fromApproval: true };
    }
  }

  if (runsRes.status === "fulfilled") {
    const runs = runsRes.value.runs ?? [];
    if (expectedRunId) {
      const exact = runs.find((r) => asText(r.run_id).trim() === expectedRunId);
      if (exact) {
        return { kind: "started", runId: exact.run_id, fromApproval: false };
      }
    }
    const liveMatch = runs.find((r) => {
      const st = asText(r.status).trim().toLowerCase();
      return (
        asText(r.kind).trim().toLowerCase() === "dispatch" &&
        LIVE_DISPATCH_STATES.has(st) &&
        parseTaskId(r.task_id) === data.request.args.task_id &&
        asText(r.agent).trim() === data.request.args.agent
      );
    });
    if (liveMatch) {
      return { kind: "started", runId: liveMatch.run_id, fromApproval: false };
    }
  }

  if (approvalRes.status === "fulfilled") {
    const detail = approvalRes.value;
    const status = asText(detail.status).trim().toLowerCase();
    if (status === "approved" && detail.pass?.state === "live") {
      return { kind: "approved_not_started", detail };
    }
    if (status === "pending") {
      return { kind: "still_pending", detail };
    }
    return { kind: "unusable", status: status || "unknown", detail };
  }

  const err =
    approvalRes.reason instanceof Error
      ? approvalRes.reason
      : runsRes.status === "rejected" && runsRes.reason instanceof Error
        ? runsRes.reason
        : new Error("Could not check run or approval status on the hub.");
  return { kind: "unknown", lookupError: err };
}

export interface DispatchCancelResponse {
  ok?: boolean;
  run_id?: string;
  state?: string;
  reason?: string;
  cessation?: string;
  termination?: string;
  termination_outcome?: string;
  fence?: number;
  message?: string;
  [key: string]: unknown;
}

export interface StopResultNotice {
  tone: "ok" | "warn" | "neutral";
  headline: string;
  stopped: string[];
  notStopped: string[];
  runId: string;
  cessation: string | null;
  termination: string | null;
}

/** Cancel one hub-dispatched run through `dispatch_cancel` (per-call CSRF). */
export async function cancelDispatchRun(params: {
  runId: string;
  reason?: string;
}): Promise<DispatchCancelResponse> {
  const args: Record<string, unknown> = { run_id: params.runId };
  const trimmed = params.reason?.trim();
  if (trimmed) args.reason = trimmed;
  return callTool<DispatchCancelResponse>("dispatch_cancel", args);
}

/**
 * Translate a `dispatch_cancel` response into honest stopped / not-stopped statements
 * matching hub cessation and termination semantics (`dispatch/mod.rs:814-882`).
 */
export function describeDispatchCancelResult(
  res: DispatchCancelResponse,
  run: Pick<LiveDispatchRun, "runId" | "evidenceRef">,
): StopResultNotice {
  const runId = asText(res.run_id).trim() || run.runId;
  const cessation = asText(res.cessation).trim().toLowerCase() || null;
  const termination =
    asText(res.termination).trim().toLowerCase() ||
    asText(res.termination_outcome).trim().toLowerCase() ||
    null;
  const reason = asText(res.reason).trim().toLowerCase();
  const state = asText(res.state).trim();
  const isNodeRouted = run.evidenceRef.startsWith("node:");

  if (res.ok === false) {
    if (reason === "already_terminal") {
      return {
        tone: "neutral",
        headline: `Run ${runId} had already ended (${state || "terminal"}).`,
        stopped: ["Nothing new was stopped."],
        notStopped: ["The run was already in a terminal state before this request."],
        runId,
        cessation,
        termination,
      };
    }
    if (reason === "cancellation_in_progress") {
      return {
        tone: "neutral",
        headline: `Stop requested for ${runId} — cancellation is already in progress.`,
        stopped: ["No duplicate stop signal was sent."],
        notStopped: [
          termination
            ? `Existing cancellation status: ${termination}.`
            : "Waiting for the in-progress cancellation to settle.",
        ],
        runId,
        cessation,
        termination,
      };
    }
    if (reason === "stale_fence") {
      return {
        tone: "warn",
        headline: `Run ${runId} moved to a newer attempt before Stop applied.`,
        stopped: ["Nothing was stopped."],
        notStopped: [
          typeof res.fence === "number"
            ? `The hub is on fence ${res.fence}; refresh to inspect the current run.`
            : "Refresh to inspect the current run before stopping.",
        ],
        runId,
        cessation,
        termination,
      };
    }
    return {
      tone: "warn",
      headline: `Stop did not run for ${runId}.`,
      stopped: ["Nothing was stopped."],
      notStopped: [
        asText(res.message).trim() ||
          (reason ? `The hub returned ${reason}.` : "The hub declined the stop request."),
      ],
      runId,
      cessation,
      termination,
    };
  }

  if (cessation === "confirmed") {
    if (termination === "killed" || termination === "killed_orphan") {
      return {
        tone: "ok",
        headline: `Stopped ${runId} (cessation confirmed).`,
        stopped: [
          "Recorded cancellation on the hub and revoked the run credential.",
          "Terminated the hub-managed process group and released the task slot.",
        ],
        notStopped: ["Sessions opened outside ua were not touched."],
        runId,
        cessation,
        termination,
      };
    }
    if (termination === "already_gone") {
      return {
        tone: "ok",
        headline: isNodeRouted
          ? `Cancelled queued node run ${runId} before launch.`
          : `Cancelled ${runId} (no live process remained).`,
        stopped: isNodeRouted
          ? [
              "Cancelled the queued node work item before launch (or it had already ended).",
              "Revoked the run credential and released the task slot.",
            ]
          : [
              "Recorded cancellation on the hub, revoked the run credential, and released the task slot.",
            ],
        notStopped: [
          isNodeRouted
            ? "Other sessions running on that machine were not touched."
            : "Sessions opened outside ua were not touched.",
        ],
        runId,
        cessation,
        termination,
      };
    }
    return {
      tone: "ok",
      headline: `Stopped ${runId} (cessation confirmed).`,
      stopped: [
        "Recorded cancellation on the hub, revoked the run credential, and released the task slot.",
      ],
      notStopped: ["Sessions opened outside ua were not touched."],
      runId,
      cessation,
      termination,
    };
  }

  if (termination === "node_cancel_requested") {
    return {
      tone: "warn",
      headline: `Stop requested for ${runId} — remote stop not confirmed yet.`,
      stopped: [
        "Marked the run cancelled on the hub, flagged the node item for cancellation, and revoked the run credential.",
      ],
      notStopped: [
        "The remote node process is not confirmed stopped yet; the task slot stays held until the node reports a receipt.",
        "Other sessions running on that machine were not touched.",
      ],
      runId,
      cessation,
      termination,
    };
  }

  if (termination === "kill_unconfirmed") {
    return {
      tone: "warn",
      headline: `Stop requested for ${runId} — process may still be running.`,
      stopped: [
        "Marked the run cancelled on the hub, revoked the run credential, and signalled the process group.",
      ],
      notStopped: [
        "At least one process remained alive; cessation is unconfirmed and the task slot stays held until retried or confirmed by an operator.",
        "Sessions opened outside ua were not touched.",
      ],
      runId,
      cessation,
      termination,
    };
  }

  if (termination === "not_ours") {
    return {
      tone: "warn",
      headline: `Stop requested for ${runId} — process was not signalled.`,
      stopped: ["Marked the run cancelled on the hub and revoked the run credential."],
      notStopped: [
        "No process was signalled because the hub could not prove ownership of the process group; cessation is unconfirmed and the task slot stays held.",
        "Sessions opened outside ua were not touched.",
      ],
      runId,
      cessation,
      termination,
    };
  }

  return {
    tone: "warn",
    headline: `Stop requested for ${runId} — cessation not confirmed.`,
    stopped: ["Marked the run cancelled on the hub and revoked the run credential."],
    notStopped: [
      termination
        ? `Cessation is not confirmed (${termination}); the task slot stays held until an operator confirms it stopped.`
        : "Cessation is not confirmed; the task slot stays held until an operator confirms it stopped.",
      "Sessions opened outside ua were not touched.",
    ],
    runId,
    cessation,
    termination,
  };
}

/** Optional URL search params for pre-filling Start from an approved plan item (`#3490` B1). */
export interface AgentsSearch {
  start_agent?: string;
  start_task?: number;
  start_node?: string;
  start_backend?: string;
  start_cwd?: string;
  start_timeout?: number;
}

export interface StartPrefill {
  agent: string;
  taskId?: number;
  node?: string;
  backend?: string;
  cwd?: string;
  timeoutS?: number;
}

function cleanSearchText(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const t = String(v).trim();
  return t.length > 0 ? t : undefined;
}

function cleanPositiveInt(v: unknown): number | undefined {
  if (typeof v === "number") {
    return Number.isSafeInteger(v) && v > 0 ? v : undefined;
  }
  if (typeof v === "string") {
    const n = parseCanonicalPositiveInt(v);
    return n !== null ? n : undefined;
  }
  return undefined;
}

/** Parse and sanitize `/agents` Start pre-fill params; returns `{}` when unused. */
export function parseAgentsSearch(raw: Record<string, unknown>): AgentsSearch {
  const start_agent = cleanSearchText(raw.start_agent);
  if (!start_agent) return {};
  const out: AgentsSearch = { start_agent };
  const start_task = cleanPositiveInt(raw.start_task);
  if (start_task !== undefined) out.start_task = start_task;
  const start_node = cleanSearchText(raw.start_node);
  if (start_node) out.start_node = start_node;
  const start_backend = cleanSearchText(raw.start_backend)?.toLowerCase();
  if (start_backend) out.start_backend = start_backend;
  const rawCwd = cleanSearchText(raw.start_cwd);
  if (rawCwd && isSafeAbsolutePosixPath(rawCwd)) out.start_cwd = normalizePosixPath(rawCwd);
  const start_timeout = cleanPositiveInt(raw.start_timeout);
  if (start_timeout !== undefined && start_timeout <= 21_600) out.start_timeout = start_timeout;
  return out;
}

export function validateAgentsSearch(raw: Record<string, unknown>): AgentsSearch {
  return parseAgentsSearch(raw);
}

export function startPrefillFromSearch(search: AgentsSearch | undefined): StartPrefill | null {
  if (!search?.start_agent) return null;
  return {
    agent: search.start_agent,
    taskId: search.start_task,
    node: search.start_node,
    backend: search.start_backend,
    cwd: search.start_cwd,
    timeoutS: search.start_timeout,
  };
}
