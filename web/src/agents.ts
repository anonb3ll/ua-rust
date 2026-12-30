/**
 * Unified Agents screen queries, pure client-side joins, and startability
 * classification (Control Center A1, task #3465).
 *
 * Uses existing read tools only (`agent_list`, `session_list`, `node_list`,
 * `coordination_manage` `question_list`, `approval_pending`, `run_list`, and
 * compact `task_list`). Finished tasks live in their own longer-lived query so
 * session/question refreshes do not re-read them on every live event. Every
 * panel settles independently via `Promise.allSettled` and checks truncation
 * flags so a failed or truncated read never marks an agent as free or displays
 * a stale task as newest.
 */
import { queryOptions } from "@tanstack/react-query";
import { ApiError, callTool } from "./api";
import type { ApprovalListRow } from "./approvals";
import {
  type AgentListResponse,
  type AgentRow,
  asInt,
  COORD_PAGE_SIZE,
  type PanelResult,
  type SessionListResponse,
  type SessionRow,
} from "./coord";
import { asText, isTruthy, parseTaskId, type RunListResponse, type RunRow } from "./runs";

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
};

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

  const sessionsTruncated = data.sessions.ok && isTruthy(data.sessions.data.truncated);
  if (sessionsTruncated) {
    truncatedPanels.push({
      key: "sessions",
      label: "open sessions",
      message: "open sessions list was truncated; some agents may have additional active sessions",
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

  const waitStatusIncomplete = !data.questions.ok || !data.approvals.ok;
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
