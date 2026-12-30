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
import { ApiError, callTool } from "./api";
import type { ApprovalListRow } from "./approvals";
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
  type SessionListResponse,
  type SessionRow,
} from "./coord";
import { asText, isTruthy, parseTaskId, type RunListResponse, type RunRow } from "./runs";
import type { Priority, TaskObjectResponse } from "./tasks";

/** Non-agent node backends excluded from dispatch_task routing (`dispatch/tools.rs`). */
const NON_RUNNABLE_BACKENDS = new Set(["acceptance", "command"]);

/** Look back 7 days for recent completed tasks with a compact limit large enough to avoid truncation. */
export const RECENT_DONE_WINDOW_DAYS = 7;
export const DONE_TASKS_LIMIT = 1000;
export const DONE_TASKS_STALE_MS = 5 * 60_000;

export interface NodeRow {
  node: string;
  agent?: string | null;
  status?: string | null;
  live?: boolean | number | null;
  backends?: string[] | null;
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
  questions: OpenQuestionRow[];
  approvals: ApprovalListRow[];
  lastResult: AgentLastResult | null;
  startability: AgentStartability;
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
  if (data.doingTasks.ok) {
    for (const t of data.doingTasks.data.tasks ?? []) {
      const agent = asText(t.claimed_by).trim();
      if (!agent) continue;
      const list = doingByAgent.get(agent) ?? [];
      list.push(t);
      doingByAgent.set(agent, list);
    }
  }

  const latestRunByAgent = new Map<string, AgentLastResult>();
  if (data.runs.ok) {
    for (const r of data.runs.data.runs ?? []) {
      if (!isFinishedRun(r)) continue;
      const agent = asText(r.agent).trim();
      if (!agent) continue;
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

    // Only blocking questions (`part` / `all`), pending approvals, or a session explicitly
    // reporting `waiting_on_person` escalate the card out of `working`. Non-blocking questions
    // (`blocks: "nothing"`) remain listed under "Waiting on you" without outranking `working`.
    const waitingOnPerson =
      approvals.length > 0 ||
      questions.some(isBlockingQuestion) ||
      sessions.some((s) => asText(s.activity) === "waiting_on_person");
    const hasWorkingSession = sessions.some(
      (s) => asText(s.activity) === "working" || (isTruthy(s.live) && asText(s.activity) === ""),
    );
    const holdsWork =
      sessions.length > 0 ||
      claimedTasks.length > 0 ||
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
      questions,
      approvals,
      lastResult,
      startability,
      summaryState,
    };

    const hasAnyWait = questions.length > 0 || approvals.length > 0;
    if (isOffline && !holdsWork && !hasAnyWait && startability.state !== "startable") {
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
  };
}
