import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, Fragment, useEffect, useRef, useState } from "react";
import {
  AGENT_MESSAGE_ACTS,
  type AgentLastResult,
  type AgentMessageAct,
  type AgentMessageRow,
  type AgentStartability,
  type AgentSummaryState,
  agentMessagesQuery,
  agentOpenTasksQuery,
  agentsBoardQuery,
  agentsDoneTasksQuery,
  agentsKeys,
  type AgentsSearch,
  type AssignResult,
  AssignStepError,
  assessTaskAssignmentConflict,
  assignExistingTaskToAgent,
  buildAgentsBoard,
  buildStartFolderChoices,
  cancelDispatchRun,
  canReplyToAgentMessage,
  canStopDispatch,
  continueAssignFromStep,
  createAndAssignTaskToAgent,
  type DeliveryNotice,
  defaultAssignMessage,
  describeDispatchCancelResult,
  describeMessageDelivery,
  type DispatchTaskArgs,
  dispatchTaskToNode,
  fetchTaskForAssignCheck,
  type FrozenDispatchRequest,
  getStartAccess,
  getStopProfileHint,
  isPosixPathInside,
  isSafeAbsolutePosixPath,
  type JoinedAgent,
  type LiveDispatchRun,
  mintActionKey,
  normalizePosixPath,
  type ParkedPreviewData,
  parseBindingChangedMessage,
  partitionAgentMessages,
  reconcileAfterLostDispatchResponse,
  sendAgentMessage,
  type StartAccess,
  type StartPrefill,
  startPrefillFromSearch,
  type StopResultNotice,
  validateParkedDispatch,
} from "./agents";
import {
  ApiError,
  ApprovalPending,
  fetchSession,
  profileCapabilityHint,
  sessionHasCapability,
} from "./api";
import { approvalKeys, fetchApprovalDetail, resolveApproval } from "./approvals";
import {
  asInt,
  formatMessageRecipient,
  normalizeSenderKind,
  parseCanonicalPositiveInt,
  type SessionRow,
} from "./coord";
import { DispatchPreview } from "./DispatchPreview";
import { type LiveState, useAgentsLive } from "./live";
import { Problem } from "./Problem";
import { asText, isTruthy, parseTaskId } from "./runs";
import { PRIORITIES, PRIORITY_LABEL, type Priority, taskKeys } from "./tasks";
import { timeAgo } from "./time";

type AgentActionPanel = "assign" | "message" | "start" | null;

const ACTIVITY: Record<string, { label: string; chip: string }> = {
  working: { label: "working", chip: "chip chip-ok" },
  waiting: { label: "waiting", chip: "chip" },
  waiting_on_person: { label: "waits for a person", chip: "chip chip-warn" },
  quiet: { label: "quiet", chip: "chip chip-warn" },
  ended: { label: "ended", chip: "chip" },
};

const SUMMARY_BADGE: Record<AgentSummaryState, { label: string; chip: string }> = {
  waiting_on_person: { label: "waits for a person", chip: "chip chip-warn" },
  working: { label: "working", chip: "chip chip-ok" },
  holding_work: { label: "holding work", chip: "chip" },
  incomplete: { label: "status unknown", chip: "chip chip-warn" },
  free: { label: "free", chip: "chip chip-ok" },
  not_running: { label: "not running", chip: "chip" },
};

const LIVE_LABEL: Record<LiveState, string> = {
  connecting: "Connecting…",
  live: "Live",
  offline: "Not live. Reload to reconnect.",
  "signed-out": "Signed out",
};

const BLOCKS_LABEL: Record<string, string> = {
  all: "blocks all",
  part: "blocks part",
  nothing: "blocks nothing",
};

const MESSAGE_ACT_LABEL: Record<AgentMessageAct, string> = {
  request: "Request",
  inform: "Inform",
  query: "Query",
};

function livenessChipClass(status: string): string {
  const lower = status.toLowerCase();
  if (lower === "live" || lower === "online" || lower === "active") return "chip chip-ok";
  if (lower === "stale" || lower === "quiet" || lower === "idle") return "chip chip-warn";
  if (lower === "offline" || lower === "dead") return "chip chip-bad";
  return "chip";
}

function startabilityChipClass(s: AgentStartability): string {
  if (s.state === "startable") return "chip chip-ok";
  if (s.state === "unknown_error") return "chip chip-warn";
  return "chip";
}

function formatWhen(ts: string): string {
  if (!ts) return "";
  const rel = timeAgo(ts);
  return rel || ts;
}

function messageStateBadge(m: AgentMessageRow): { label: string; chip: string } {
  const state = asText(m.delivery?.state).trim().toLowerCase();
  if (state === "answered" || isTruthy(m.answered)) {
    return { label: "answered", chip: "chip chip-ok" };
  }
  if (state === "acked" || asText(m.acked_at).trim() !== "") {
    return { label: "acked", chip: "chip chip-ok" };
  }
  if (state === "read" || asText(m.read_at).trim() !== "") {
    return { label: "read", chip: "chip" };
  }
  return { label: "in mailbox", chip: "chip chip-warn" };
}

function threadHeadingLabel(messages: AgentMessageRow[]): string {
  const taskIds = new Set<number>();
  for (const m of messages) {
    const tid = parseTaskId(m.task_id);
    if (tid !== null) taskIds.add(tid);
  }
  if (taskIds.size === 1) {
    const [only] = taskIds;
    return `Conversation about task #${only}`;
  }
  return "Conversation";
}

export function AgentsPage({ search }: { search?: AgentsSearch } = {}) {
  const client = useQueryClient();
  const startPrefill = startPrefillFromSearch(search);
  const live = useAgentsLive(client);
  const query = useQuery(agentsBoardQuery());
  const doneTasksQuery = useQuery(agentsDoneTasksQuery());
  const openTasksQuery = useQuery(agentOpenTasksQuery());
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    staleTime: 60_000,
  });
  const startAccess = getStartAccess(sessionQuery.data);
  const allowStop = canStopDispatch(sessionQuery.data);
  const stopProfileHint = getStopProfileHint(sessionQuery.data);
  const canAssignExisting = sessionHasCapability(sessionQuery.data, "task_update");
  const canAssignNew = canAssignExisting && sessionHasCapability(sessionQuery.data, "task_add");
  const canMessage = sessionHasCapability(sessionQuery.data, "message_send");
  const assignHint = !canAssignExisting
    ? profileCapabilityHint(sessionQuery.data, "Assign task", [
        ...(sessionHasCapability(sessionQuery.data, "task_add") ? [] : ["task_add"]),
        "task_update",
      ])
    : null;
  const assignNewHint =
    canAssignExisting && !canAssignNew
      ? profileCapabilityHint(sessionQuery.data, "Create and assign a new task", ["task_add"])
      : null;
  const messageHint = !canMessage
    ? profileCapabilityHint(sessionQuery.data, "Message", ["message_send"])
    : null;
  const missingAgentActions: string[] = [];
  const missingAgentTools: string[] = [];
  if (sessionQuery.data?.ui_capabilities) {
    if (!sessionHasCapability(sessionQuery.data, "dispatch_task")) {
      missingAgentActions.push("Start");
      missingAgentTools.push("dispatch_task");
    }
    if (!sessionHasCapability(sessionQuery.data, "dispatch_cancel")) {
      missingAgentActions.push("Stop");
      missingAgentTools.push("dispatch_cancel");
    }
    if (!canAssignExisting) {
      missingAgentActions.push("Assign task");
      if (!sessionHasCapability(sessionQuery.data, "task_add")) missingAgentTools.push("task_add");
      missingAgentTools.push("task_update");
    } else if (!canAssignNew) {
      missingAgentActions.push("Create and assign a new task");
      missingAgentTools.push("task_add");
    }
    if (!canMessage) {
      missingAgentActions.push("Message");
      missingAgentTools.push("message_send");
    }
  }
  const agentsProfileBanner =
    missingAgentActions.length > 0
      ? profileCapabilityHint(
          sessionQuery.data,
          missingAgentActions.join(", "),
          missingAgentTools,
        )
      : null;
  const openTasksPanel = openTasksQuery.isSuccess
    ? { ok: true as const, data: openTasksQuery.data }
    : openTasksQuery.isError
      ? {
          ok: false as const,
          error:
            openTasksQuery.error instanceof Error
              ? openTasksQuery.error
              : new Error(String(openTasksQuery.error)),
        }
      : undefined;
  const board = query.data
    ? buildAgentsBoard(
        query.data,
        doneTasksQuery.data,
        openTasksPanel,
        sessionQuery.data?.identity,
      )
    : null;
  const isFetching = query.isFetching || doneTasksQuery.isFetching || openTasksQuery.isFetching;
  const totalAgents = board ? board.active.length + board.offline.length : 0;
  const waitingCount = board
    ? board.active.filter((a) => a.summaryState === "waiting_on_person").length
    : 0;
  const matchedStartableAgent =
    startPrefill && board
      ? board.active.find(
          (a) =>
            a.label.toLowerCase() === startPrefill.agent.toLowerCase() &&
            a.startableNodes.length > 0,
        ) ?? null
      : null;

  function handleRefresh() {
    void query.refetch();
    void doneTasksQuery.refetch();
    void openTasksQuery.refetch();
    void client.invalidateQueries({ queryKey: agentsKeys.messagesAll() });
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Agents</h1>
          <p className="mt-1 text-sm text-muted">
            One view per agent: current work, activity, what waits on you, last result, whether ua
            can start or stop it, and direct task assignment and messaging.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <span
            role="status"
            className={`text-sm ${live === "live" ? "text-ok" : live === "connecting" ? "text-muted" : "text-warn"}`}
          >
            {LIVE_LABEL[live]}
          </span>
          <button type="button" className="btn" disabled={isFetching} onClick={handleRefresh}>
            {isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      {agentsProfileBanner && (
        <section
          role="status"
          data-slot="agents-profile-note"
          className="mb-4 rounded-lg border border-warn bg-surface p-3 text-sm text-warn"
        >
          {agentsProfileBanner}
        </section>
      )}

      {query.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading agents…
        </p>
      ) : board ? (
        <div className="grid gap-6">
          {startPrefill && !startAccess.allowed && startAccess.reason !== "loading" && startAccess.message && (
            <p role="alert" className="rounded-lg border border-warn bg-surface p-3 text-sm text-warn">
              {startAccess.message}
            </p>
          )}
          {startPrefill && startAccess.allowed && !matchedStartableAgent && (
            <p role="alert" className="rounded-lg border border-warn bg-surface p-3 text-sm text-warn">
              Cannot pre-fill Start for <bdi>{startPrefill.agent}</bdi>: that agent has no online
              startable node right now.
            </p>
          )}
          {(board.failedPanels.length > 0 || board.truncatedPanels.length > 0) && (
            <section
              role="alert"
              aria-label="Incomplete agent data"
              className="rounded-lg border border-warn bg-surface p-4 text-sm"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="font-semibold text-warn">
                    {board.failedPanels.length > 0
                      ? "Some agent reads failed"
                      : "Some agent reads were truncated"}
                    {board.workStatusIncomplete
                      ? " — agents below may be active or waiting, so none are marked free."
                      : "."}
                  </p>
                  <ul className="mt-2 list-disc pl-5 text-muted">
                    {board.failedPanels.map((p) => (
                      <li key={`err-${p.key}`}>
                        Could not load {p.label}: {p.message}
                      </li>
                    ))}
                    {board.truncatedPanels.map((p) => (
                      <li key={`trunc-${p.key}`}>{p.message}</li>
                    ))}
                  </ul>
                </div>
                <button type="button" className="btn" onClick={handleRefresh}>
                  Try again
                </button>
              </div>
            </section>
          )}

          {totalAgents === 0 && !board.rosterFailed && !board.sessionsFailed ? (
            <section aria-labelledby="active-agents-h">
              <h2 id="active-agents-h" className="mb-2 text-lg font-semibold">
                Active and holding work
              </h2>
              <p className="my-3 text-sm text-muted">
                No agent has been seen yet. Ask your administrator to connect each assistant to this
                workspace with its own account.{" "}
                <Link to="/work" search={{ example: "welcome" }}>
                  Try a connection check and a sample task
                </Link>
                .
              </p>
            </section>
          ) : (
            <>
              <section aria-labelledby="active-agents-h">
                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <h2 id="active-agents-h" className="text-lg font-semibold">
                    Active and holding work
                  </h2>
                  <span className="chip">{board.active.length}</span>
                  {waitingCount > 0 && (
                    <span className="chip chip-warn">{waitingCount} waiting on you</span>
                  )}
                </div>

                {board.active.length === 0 ? (
                  <p className="my-3 text-sm text-muted">
                    {board.workStatusIncomplete
                      ? "No active agents could be confirmed because one or more reads were incomplete."
                      : "No agents are currently active or holding work."}
                  </p>
                ) : (
                  <div className="grid gap-4">
                    {board.active.map((agent) => {
                      const agentPrefill =
                        startPrefill &&
                        agent.label.toLowerCase() === startPrefill.agent.toLowerCase()
                          ? startPrefill
                          : null;
                      return (
                        <AgentCard
                          key={agent.label}
                          agent={agent}
                          startAccess={startAccess}
                          allowStop={allowStop}
                          startPrefill={agentPrefill}
                          stopProfileHint={stopProfileHint}
                          canAssignExisting={canAssignExisting}
                          assignHint={assignHint}
                          assignNewHint={assignNewHint}
                          canMessage={canMessage}
                          messageHint={messageHint}
                          sessionsFailed={board.sessionsFailed}
                          doingTasksFailed={board.doingTasksFailed}
                          openTasksFailed={board.openTasksFailed}
                          openTasksTruncated={board.openTasksTruncated}
                          waitStatusIncomplete={board.waitStatusIncomplete}
                          lastResultIncomplete={board.lastResultIncomplete}
                          doneTasksTruncated={board.doneTasksTruncated}
                        />
                      );
                    })}
                  </div>
                )}
              </section>

              {board.offline.length > 0 && (
                <section aria-labelledby="offline-agents-h">
                  <details className="rounded-lg border border-line bg-surface p-4">
                    <summary
                      id="offline-agents-h"
                      className="cursor-pointer text-sm font-medium text-muted select-none"
                    >
                      Offline agents without active work ({board.offline.length})
                    </summary>
                    <div className="mt-4 overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-2 font-medium">Agent</th>
                            <th scope="col" className="px-2 py-2 font-medium">Status</th>
                            <th scope="col" className="px-2 py-2 font-medium">Start</th>
                            <th scope="col" className="px-2 py-2 font-medium">Last result</th>
                            <th scope="col" className="px-2 py-2 font-medium">Last seen</th>
                            <th scope="col" className="px-2 py-2 font-medium">Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {board.offline.map((agent) => (
                            <OfflineAgentRow
                              key={agent.label}
                              agent={agent}
                              canAssignExisting={canAssignExisting}
                              assignHint={assignHint}
                              assignNewHint={assignNewHint}
                              canMessage={canMessage}
                              messageHint={messageHint}
                              lastResultIncomplete={board.lastResultIncomplete}
                              doneTasksTruncated={board.doneTasksTruncated}
                            />
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                </section>
              )}
            </>
          )}
        </div>
      ) : null}
    </>
  );
}

function OfflineAgentRow({
  agent,
  canAssignExisting,
  assignHint,
  assignNewHint,
  canMessage,
  messageHint,
  lastResultIncomplete,
  doneTasksTruncated,
}: {
  agent: JoinedAgent;
  canAssignExisting: boolean;
  assignHint: string | null;
  assignNewHint: string | null;
  canMessage: boolean;
  messageHint: string | null;
  lastResultIncomplete: boolean;
  doneTasksTruncated: boolean;
}) {
  const [openPanel, setOpenPanel] = useState<AgentActionPanel>(null);
  const summary = SUMMARY_BADGE[agent.summaryState];

  function toggle(panel: Exclude<AgentActionPanel, null>) {
    setOpenPanel((cur) => (cur === panel ? null : panel));
  }

  return (
    <Fragment>
      <tr className="border-b border-line last:border-b-0 hover:bg-hover">
        <td className="px-2 py-2">
          <strong>{agent.label}</strong>
          {(agent.kind || agent.host) && (
            <span className="block text-xs text-muted">
              {[agent.kind, agent.host].filter(Boolean).join(" · ")}
            </span>
          )}
        </td>
        <td className="px-2 py-2 whitespace-nowrap">
          <span className={summary.chip}>{summary.label}</span>
        </td>
        <td className="px-2 py-2">
          <span className={startabilityChipClass(agent.startability)}>
            {agent.startability.label}
          </span>
          {agent.startability.detail && (
            <span className="block text-xs text-muted">{agent.startability.detail}</span>
          )}
        </td>
        <td className="px-2 py-2">
          <LastResultSummary
            result={agent.lastResult}
            incomplete={lastResultIncomplete}
            truncated={doneTasksTruncated}
          />
        </td>
        <td className="px-2 py-2 text-xs text-muted">
          {agent.lastSeen ? (
            <time dateTime={agent.lastSeen} title={agent.lastSeen}>
              {formatWhen(agent.lastSeen)}
            </time>
          ) : (
            "never"
          )}
        </td>
        <td className="px-2 py-2 whitespace-nowrap" data-slot="agent-actions">
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              className="btn"
              aria-expanded={openPanel === "assign"}
              disabled={!canAssignExisting}
              title={assignHint ?? undefined}
              onClick={() => toggle("assign")}
            >
              Assign task
            </button>
            <button
              type="button"
              className="btn"
              aria-expanded={openPanel === "message"}
              onClick={() => toggle("message")}
            >
              Message
            </button>
          </div>
        </td>
      </tr>
      {openPanel !== null && (
        <tr className="border-b border-line bg-raised/60">
          <td colSpan={6} className="p-3">
            {openPanel === "assign" ? (
              <AgentAssignPanel
                agent={agent}
                assignNewHint={assignNewHint}
                onClose={() => setOpenPanel(null)}
              />
            ) : (
              <AgentMessagesPanel
                agent={agent}
                canMessage={canMessage}
                messageHint={messageHint}
                onClose={() => setOpenPanel(null)}
              />
            )}
          </td>
        </tr>
      )}
    </Fragment>
  );
}

function AgentCard({
  agent,
  startAccess,
  allowStop,
  startPrefill,
  stopProfileHint,
  canAssignExisting,
  assignHint,
  assignNewHint,
  canMessage,
  messageHint,
  sessionsFailed,
  doingTasksFailed,
  openTasksFailed,
  openTasksTruncated,
  waitStatusIncomplete,
  lastResultIncomplete,
  doneTasksTruncated,
}: {
  agent: JoinedAgent;
  startAccess: StartAccess;
  allowStop: boolean;
  startPrefill?: StartPrefill | null;
  stopProfileHint: string | null;
  canAssignExisting: boolean;
  assignHint: string | null;
  assignNewHint: string | null;
  canMessage: boolean;
  messageHint: string | null;
  sessionsFailed: boolean;
  doingTasksFailed: boolean;
  openTasksFailed: boolean;
  openTasksTruncated: boolean;
  waitStatusIncomplete: boolean;
  lastResultIncomplete: boolean;
  doneTasksTruncated: boolean;
}) {
  const hasStartableNode = agent.startableNodes.length > 0;
  const prefillKey = startPrefill
    ? `${startPrefill.agent}|${startPrefill.taskId ?? ""}|${startPrefill.node ?? ""}|${startPrefill.backend ?? ""}|${startPrefill.cwd ?? ""}|${startPrefill.timeoutS ?? ""}`
    : null;
  const autoOpenedKeyRef = useRef<string | null>(null);
  const [openPanel, setOpenPanel] = useState<AgentActionPanel>(() => {
    if (prefillKey && startAccess.allowed && hasStartableNode) {
      autoOpenedKeyRef.current = prefillKey;
      return "start";
    }
    return null;
  });
  useEffect(() => {
    if (
      prefillKey &&
      autoOpenedKeyRef.current !== prefillKey &&
      startAccess.allowed &&
      hasStartableNode
    ) {
      autoOpenedKeyRef.current = prefillKey;
      setOpenPanel("start");
    }
  }, [prefillKey, startAccess.allowed, hasStartableNode]);
  const [startInFlight, setStartInFlight] = useState(false);
  const [stopNotices, setStopNotices] = useState<StopResultNotice[]>([]);
  const summary = SUMMARY_BADGE[agent.summaryState];
  const metaParts = [agent.kind, agent.host].filter(Boolean);
  const offlineOwnedSummary =
    !hasStartableNode && agent.ownedNodes.length > 0
      ? agent.ownedNodes.every((n) => !n.live)
        ? `Node ${agent.ownedNodes.map((n) => n.node).join(", ")} is offline.`
        : `Node ${agent.ownedNodes.map((n) => n.node).join(", ")} advertises no runnable backends.`
      : null;

  function recordStopNotice(notice: StopResultNotice) {
    setStopNotices((prev) => [notice, ...prev.filter((n) => n.runId !== notice.runId)]);
  }

  function dismissStopNotice(runId: string) {
    setStopNotices((prev) => prev.filter((n) => n.runId !== runId));
  }

  function toggle(panel: Exclude<AgentActionPanel, null>) {
    if (startInFlight) return;
    setOpenPanel((cur) => (cur === panel ? null : panel));
  }

  return (
    <article
      aria-labelledby={`agent-${agent.label}-h`}
      className="rounded-lg border border-line bg-surface p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 id={`agent-${agent.label}-h`} className="text-base font-semibold">
              {agent.label}
            </h3>
            <span className={summary.chip}>{summary.label}</span>
            <span className={livenessChipClass(agent.liveness)}>{agent.liveness}</span>
          </div>
          <p className="mt-1 text-xs text-muted">
            {metaParts.length > 0 ? `${metaParts.join(" · ")} · ` : ""}
            {agent.lastSeen ? (
              <>
                last seen{" "}
                <time dateTime={agent.lastSeen} title={agent.lastSeen}>
                  {formatWhen(agent.lastSeen)}
                </time>
              </>
            ) : (
              "never seen"
            )}
          </p>
        </div>

        <div className="text-right">
          <span className={startabilityChipClass(agent.startability)}>
            {agent.startability.label}
          </span>
          {agent.startability.detail && (
            <p className="mt-1 text-xs text-muted">{agent.startability.detail}</p>
          )}
        </div>
      </div>

      <div className="mt-3 grid gap-4 md:grid-cols-3">
        <div className="md:col-span-2">
          <h4 className="mb-1.5 text-xs font-semibold tracking-wide text-muted uppercase">
            Current work &amp; sessions
          </h4>
          {sessionsFailed ? (
            <p className="text-sm text-warn">
              Open sessions unavailable
              {agent.rosterOpenSessions > 0
                ? ` (roster reports ${agent.rosterOpenSessions} open)`
                : ""}
              .
            </p>
          ) : agent.sessions.length > 0 ? (
            <ul className="m-0 grid list-none gap-2 p-0">
              {agent.sessions.map((s) => (
                <SessionItem key={s.id} session={s} />
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">No open sessions.</p>
          )}

          {agent.extraClaimedTasks.length > 0 && (
            <div className="mt-2">
              <p className="text-xs font-medium text-muted">Claimed tasks</p>
              <ul className="mt-1 list-disc pl-5 text-sm">
                {agent.extraClaimedTasks.map((t) => {
                  const taskId = parseTaskId(t.id);
                  return (
                    <li key={String(t.id)}>
                      {taskId !== null ? (
                        <Link to="/work" search={{ task: taskId }}>
                          #{taskId}
                        </Link>
                      ) : (
                        <span>#{String(t.id)}</span>
                      )}{" "}
                      <bdi className="break-words">{asText(t.title)}</bdi>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          {doingTasksFailed && (
            <p className="mt-1 text-xs text-warn">
              Active claimed tasks unavailable
              {agent.rosterActiveTasks > 0
                ? ` (roster reports ${agent.rosterActiveTasks} active)`
                : ""}
              .
            </p>
          )}

          {agent.assignedTasks.length > 0 && (
            <div className="mt-2">
              <p className="text-xs font-medium text-muted">Assigned, waiting for claim</p>
              <ul className="mt-1 list-disc pl-5 text-sm">
                {agent.assignedTasks.map((t) => {
                  const taskId = parseTaskId(t.id);
                  return (
                    <li key={String(t.id)}>
                      {taskId !== null ? (
                        <Link to="/work" search={{ task: taskId }}>
                          #{taskId}
                        </Link>
                      ) : (
                        <span>#{String(t.id)}</span>
                      )}{" "}
                      <bdi className="break-words">{asText(t.title)}</bdi>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          {openTasksFailed && (
            <p className="mt-1 text-xs text-warn">Assigned unclaimed tasks unavailable.</p>
          )}

          {openTasksTruncated && (
            <p className="mt-1 text-xs text-warn">
              Assigned tasks list was truncated; some assigned tasks waiting for a claim may not be
              shown.
            </p>
          )}

          {(agent.liveDispatchRuns.length > 0 || stopNotices.length > 0) && (
            <HubDispatchRunsSection
              agentLabel={agent.label}
              runs={agent.liveDispatchRuns}
              allowStop={allowStop}
              stopProfileHint={stopProfileHint}
              stopNotices={stopNotices}
              onStopResult={recordStopNotice}
              onDismissNotice={dismissStopNotice}
            />
          )}
        </div>

        <div className="grid gap-3">
          <div>
            <h4 className="mb-1.5 text-xs font-semibold tracking-wide text-muted uppercase">
              Waiting on you
            </h4>
            {agent.questions.length === 0 && agent.approvals.length === 0 ? (
              waitStatusIncomplete ? (
                <p className="text-sm text-warn">
                  Wait checks are incomplete; this agent may still be waiting on you.
                </p>
              ) : (
                <p className="text-sm text-muted">Nothing waiting.</p>
              )
            ) : (
              <ul className="m-0 grid list-none gap-2 p-0 text-sm">
                {agent.questions.map((q) => {
                  const blocks = asText(q.blocks);
                  const created = asText(q.created_at);
                  return (
                    <li
                      key={q.question_id}
                      className="rounded border border-warn/40 bg-raised px-2.5 py-2"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="chip chip-warn">Question</span>
                        {blocks && BLOCKS_LABEL[blocks] && (
                          <span className="text-xs text-muted">{BLOCKS_LABEL[blocks]}</span>
                        )}
                      </div>
                      <p className="mt-1">
                        <bdi className="break-words">{asText(q.question)}</bdi>
                      </p>
                      <p className="mt-1 text-xs text-muted">
                        <Link to="/approvals" hash={`question-${q.question_id}`}>
                          Answer question
                        </Link>
                        {created && (
                          <>
                            {" · "}
                            <time dateTime={created} title={created}>
                              {formatWhen(created)}
                            </time>
                          </>
                        )}
                      </p>
                    </li>
                  );
                })}
                {agent.approvals.map((a) => (
                  <li
                    key={a.id}
                    className="rounded border border-warn/40 bg-raised px-2.5 py-2"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="chip chip-warn">Approval</span>
                      <code className="text-xs">{a.tool}</code>
                    </div>
                    <p className="mt-1 text-xs text-muted">
                      <Link to="/approvals/$id" params={{ id: String(a.id) }}>
                        Open approval #{a.id}
                      </Link>
                      {a.created_at && (
                        <>
                          {" · "}
                          <time dateTime={a.created_at} title={a.created_at}>
                            {formatWhen(a.created_at)}
                          </time>
                        </>
                      )}
                    </p>
                  </li>
                ))}
              </ul>
            )}
            {waitStatusIncomplete && (agent.questions.length > 0 || agent.approvals.length > 0) && (
              <p className="mt-1 text-xs text-warn">Wait checks are incomplete; list may be missing items.</p>
            )}
          </div>

          <div>
            <h4 className="mb-1.5 text-xs font-semibold tracking-wide text-muted uppercase">
              Last result
            </h4>
            <LastResultSummary
              result={agent.lastResult}
              incomplete={lastResultIncomplete}
              truncated={doneTasksTruncated}
            />
          </div>
        </div>
      </div>

      <div
        data-slot="agent-actions"
        aria-label={`Actions for ${agent.label}`}
        className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3"
      >
        <button
          type="button"
          className={openPanel === "assign" ? "btn btn-primary" : "btn"}
          aria-expanded={openPanel === "assign"}
          disabled={startInFlight || !canAssignExisting}
          title={assignHint ?? undefined}
          onClick={() => toggle("assign")}
        >
          Assign task
        </button>
        <button
          type="button"
          className={openPanel === "message" ? "btn btn-primary" : "btn"}
          aria-expanded={openPanel === "message"}
          disabled={startInFlight}
          onClick={() => toggle("message")}
        >
          Message
        </button>
        {startAccess.allowed && hasStartableNode && (
          <button
            type="button"
            className={openPanel === "start" ? "btn btn-primary" : "btn"}
            aria-expanded={openPanel === "start"}
            disabled={startInFlight}
            onClick={() => toggle("start")}
          >
            Start
          </button>
        )}
        {startAccess.allowed && offlineOwnedSummary && (
          <span className="text-xs text-muted">Start unavailable: {offlineOwnedSummary}</span>
        )}
        {!startAccess.allowed && startAccess.reason !== "loading" && hasStartableNode && (
          <span data-slot="start-policy-note" className="text-xs text-muted">
            {startAccess.message}
          </span>
        )}
      </div>

      {openPanel === "assign" && canAssignExisting && (
        <div className="mt-3">
          <AgentAssignPanel
            agent={agent}
            assignNewHint={assignNewHint}
            onClose={() => setOpenPanel(null)}
          />
        </div>
      )}
      {openPanel === "message" && (
        <div className="mt-3">
          <AgentMessagesPanel
            agent={agent}
            canMessage={canMessage}
            messageHint={messageHint}
            onClose={() => setOpenPanel(null)}
          />
        </div>
      )}
      {openPanel === "start" && startAccess.allowed && (
        <div className="mt-3">
          <AgentStartPanel
            agent={agent}
            initialStart={startPrefill}
            onInFlightChange={setStartInFlight}
            onClose={() => {
              setStartInFlight(false);
              setOpenPanel(null);
            }}
          />
        </div>
      )}
    </article>
  );
}

// ---------------------------------------------------------------------------
// Start panel (#3467 Part 2)
// ---------------------------------------------------------------------------

type StartPhase =
  | { kind: "configure" }
  | { kind: "parking"; request: FrozenDispatchRequest }
  | { kind: "preview"; data: ParkedPreviewData; resolveError?: Error | null }
  | { kind: "confirming"; data: ParkedPreviewData; step: "resolving" | "dispatching" }
  | { kind: "approved_not_started"; data: ParkedPreviewData; error: Error }
  | { kind: "reconciling"; data: ParkedPreviewData; cause: Error }
  | { kind: "unknown_outcome"; data: ParkedPreviewData; cause: Error; lookupError: Error }
  | { kind: "withdrawing"; data: ParkedPreviewData; decision: "deny" | "revoke" }
  | {
      kind: "binding_refresh_failed";
      request: FrozenDispatchRequest;
      oldApprovalId: number;
      newApprovalId: number;
      oldStatus: "revoked" | "already_expired" | "revoke_failed";
      error: Error;
    }
  | { kind: "unusable"; data: ParkedPreviewData; status: string }
  | { kind: "disabled_by_config"; message: string }
  | {
      kind: "started";
      runId: string;
      taskId: number;
      node: string;
      backend: string;
      cwd: string;
      itemId: string | null;
      waiting: unknown;
      recoveredAfterLostResponse: boolean;
    };

function isNetworkOrServerError(err: unknown): boolean {
  if (err instanceof ApiError) return err.status >= 500;
  return err instanceof Error && !(err instanceof ApprovalPending);
}

function AgentStartPanel({
  agent,
  initialStart,
  onClose,
  onInFlightChange,
}: {
  agent: JoinedAgent;
  initialStart?: StartPrefill | null;
  onClose: () => void;
  onInFlightChange?: (inFlight: boolean) => void;
}) {
  const client = useQueryClient();
  const openTasksQuery = useQuery(agentOpenTasksQuery());
  const busyRef = useRef(false);

  const initialNode =
    initialStart?.node && agent.startableNodes.some((n) => n.node === initialStart.node)
      ? initialStart.node
      : agent.startableNodes.length === 1
        ? agent.startableNodes[0]!.node
        : "";
  const initialNodeInfo = agent.startableNodes.find((n) => n.node === initialNode) ?? null;
  const initialBackends = initialNodeInfo?.runnableBackends ?? [];
  const initialBackend =
    initialStart?.backend && initialBackends.includes(initialStart.backend)
      ? initialStart.backend
      : initialBackends.length === 1
        ? initialBackends[0]!
        : "";
  const initialFolder = (() => {
    if (!initialStart?.cwd || !isSafeAbsolutePosixPath(initialStart.cwd)) return "";
    const norm = normalizePosixPath(initialStart.cwd);
    const choices = buildStartFolderChoices(initialNodeInfo, norm);
    return choices.options.some((o) => o.value === norm) ? norm : "";
  })();
  const prefillSkipped: string[] = [];
  if (initialStart?.node && initialStart.node !== initialNode) {
    prefillSkipped.push(`node ${initialStart.node}`);
  }
  if (initialStart?.backend && initialStart.backend !== initialBackend) {
    prefillSkipped.push(`backend ${initialStart.backend}`);
  }
  if (initialStart?.cwd && normalizePosixPath(initialStart.cwd) !== initialFolder) {
    prefillSkipped.push(`folder ${initialStart.cwd}`);
  }

  const [selectedTaskId, setSelectedTaskId] = useState(
    initialStart?.taskId ? String(initialStart.taskId) : "",
  );
  const [selectedNode, setSelectedNode] = useState(initialNode);
  const [selectedBackend, setSelectedBackend] = useState(initialBackend);
  const [selectedFolder, setSelectedFolder] = useState(initialFolder);
  const [customPrompt, setCustomPrompt] = useState("");
  const [timeoutText, setTimeoutText] = useState(
    initialStart?.timeoutS ? String(initialStart.timeoutS) : "",
  );
  const [checkingTask, setCheckingTask] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<Error | null>(null);
  const [withdrawnNotice, setWithdrawnNotice] = useState<string | null>(null);
  const [phase, setPhase] = useState<StartPhase>({ kind: "configure" });

  const inFlight =
    checkingTask ||
    phase.kind === "parking" ||
    phase.kind === "confirming" ||
    phase.kind === "reconciling" ||
    phase.kind === "withdrawing";

  useEffect(() => {
    onInFlightChange?.(inFlight);
    return () => onInFlightChange?.(false);
  }, [inFlight, onInFlightChange]);

  const activeNodeInfo =
    agent.startableNodes.find((n) => n.node === selectedNode) ?? null;
  const availableBackends = activeNodeInfo?.runnableBackends ?? [];

  const openTasks = openTasksQuery.data?.tasks ?? [];
  const findKnownTask = (rawId: string) => {
    const id = parseCanonicalPositiveInt(rawId);
    if (id === null) return null;
    return (
      agent.claimedTasks.find((t) => parseTaskId(t.id) === id) ??
      openTasks.find((t) => parseTaskId(t.id) === id) ??
      null
    );
  };
  const knownSelectedTask = findKnownTask(selectedTaskId);
  const prefillTaskPath =
    initialStart?.cwd &&
    initialStart.taskId !== undefined &&
    selectedTaskId === String(initialStart.taskId)
      ? initialStart.cwd
      : null;
  const folderChoices = buildStartFolderChoices(
    activeNodeInfo,
    knownSelectedTask?.worktree_path ?? prefillTaskPath,
  );

  function handleTaskChange(nextTaskId: string) {
    setSelectedTaskId(nextTaskId);
    const nextTask = findKnownTask(nextTaskId);
    const nextChoices = buildStartFolderChoices(activeNodeInfo, nextTask?.worktree_path);
    if (nextChoices.existingTaskPath && nextChoices.existingTaskPathValid) {
      setSelectedFolder(nextChoices.existingTaskPath);
    } else {
      setSelectedFolder("");
    }
    setValidationError(null);
    setSubmitError(null);
  }

  function handleNodeChange(nextNode: string) {
    setSelectedNode(nextNode);
    const info = agent.startableNodes.find((n) => n.node === nextNode) ?? null;
    if (info && info.runnableBackends.length === 1) {
      setSelectedBackend(info.runnableBackends[0]!);
    } else if (!info || !info.runnableBackends.includes(selectedBackend)) {
      setSelectedBackend("");
    }
    const nextChoices = buildStartFolderChoices(info, knownSelectedTask?.worktree_path);
    if (nextChoices.existingTaskPath && nextChoices.existingTaskPathValid) {
      setSelectedFolder(nextChoices.existingTaskPath);
    } else if (!nextChoices.options.some((o) => o.value === selectedFolder)) {
      setSelectedFolder("");
    }
    setValidationError(null);
    setSubmitError(null);
  }

  function invalidateAfterDispatchChange() {
    void client.invalidateQueries({ queryKey: agentsKeys.board() });
    void client.invalidateQueries({ queryKey: approvalKeys.all });
    void client.invalidateQueries({ queryKey: taskKeys.all });
  }

  async function handlePark(e: FormEvent) {
    e.preventDefault();
    if (busyRef.current || phase.kind !== "configure") return;

    setValidationError(null);
    setSubmitError(null);
    setWithdrawnNotice(null);

    const taskId = parseCanonicalPositiveInt(selectedTaskId);
    if (taskId === null) {
      setValidationError("Choose a task or enter a positive task #.");
      return;
    }

    const nodeInfo = agent.startableNodes.find((n) => n.node === selectedNode);
    if (!nodeInfo || !nodeInfo.live) {
      setValidationError(
        selectedNode
          ? `Node ${selectedNode} is offline. Bring it online before starting.`
          : "Choose an online node owned by this agent.",
      );
      return;
    }
    if (!selectedBackend || !nodeInfo.runnableBackends.includes(selectedBackend)) {
      setValidationError("Choose an explicit runnable backend for this node.");
      return;
    }

    let timeoutS: number | undefined;
    if (timeoutText.trim() !== "") {
      const parsedTimeout = parseCanonicalPositiveInt(timeoutText);
      if (parsedTimeout === null || parsedTimeout > 21600) {
        setValidationError("Time limit must be a whole number of seconds between 1 and 21600.");
        return;
      }
      timeoutS = parsedTimeout;
    }

    busyRef.current = true;
    setCheckingTask(true);
    try {
      const task = await fetchTaskForAssignCheck(taskId);
      setCheckingTask(false);
      const taskStatus = asText(task.status).trim().toLowerCase();
      if (taskStatus === "done" || taskStatus === "cancelled") {
        setValidationError(`Task #${taskId} is already ${taskStatus} and cannot be started.`);
        return;
      }
      const freshChoices = buildStartFolderChoices(nodeInfo, task.worktree_path);
      let intendedCwd: string;
      if (selectedFolder) {
        if (!isSafeAbsolutePosixPath(selectedFolder)) {
          setValidationError("Choose a valid folder from the Folder list before starting.");
          return;
        }
        const normSelected = normalizePosixPath(selectedFolder);
        if (!freshChoices.options.some((o) => o.value === normSelected)) {
          setValidationError(
            `Selected folder (${normSelected}) is not available on node ${nodeInfo.node}. Choose a folder from the Folder list before starting.`,
          );
          return;
        }
        if (
          nodeInfo.worktreeRoots !== null &&
          !nodeInfo.worktreeRoots.some((r) => isPosixPathInside(normSelected, r))
        ) {
          const rootsLabel =
            nodeInfo.worktreeRoots.length > 0 ? nodeInfo.worktreeRoots.join(", ") : "none";
          setValidationError(
            `Selected folder (${normSelected}) is outside node ${nodeInfo.node}'s configured roots (${rootsLabel}).`,
          );
          return;
        }
        intendedCwd = normSelected;
      } else if (freshChoices.existingTaskPath && freshChoices.existingTaskPathValid) {
        intendedCwd = freshChoices.existingTaskPath;
        setSelectedFolder(intendedCwd);
      } else if (!freshChoices.existingTaskPath) {
        setValidationError(
          freshChoices.options.length > 0
            ? `Task #${taskId} has no valid absolute working directory (worktree_path). Choose a folder from the Folder list before starting.`
            : `Task #${taskId} has no valid absolute working directory (worktree_path). Assign an explicit worktree on the task before starting so the node does not fall back to a generic root.`,
        );
        return;
      } else {
        const rootsLabel =
          nodeInfo.worktreeRoots && nodeInfo.worktreeRoots.length > 0
            ? nodeInfo.worktreeRoots.join(", ")
            : "none";
        setValidationError(
          `Task #${taskId}'s worktree (${freshChoices.existingTaskPath}) is outside node ${nodeInfo.node}'s configured roots (${rootsLabel}). Choose a folder from this node's list or pick a matching node.`,
        );
        return;
      }

      const rawExisting = asText(task.worktree_path).trim();
      const existingDisplay =
        rawExisting && isSafeAbsolutePosixPath(rawExisting)
          ? normalizePosixPath(rawExisting)
          : rawExisting || null;
      const replacesWorktreePath =
        existingDisplay && existingDisplay !== intendedCwd ? existingDisplay : null;

      const args: DispatchTaskArgs = {
        task_id: taskId,
        agent: agent.label,
        node: nodeInfo.node,
        backend: selectedBackend,
        node_cwd: intendedCwd,
        review_on_finish: true,
      };
      const trimmedPrompt = customPrompt.trim();
      if (trimmedPrompt) args.prompt = trimmedPrompt;
      if (timeoutS !== undefined) args.node_timeout_s = timeoutS;

      const request: FrozenDispatchRequest = {
        attemptKey: mintActionKey("ui-dispatch"),
        args,
        intendedCwd,
        replacesWorktreePath,
        taskTitle: asText(task.title).trim(),
      };

      setPhase({ kind: "parking", request });

      try {
        const started = await dispatchTaskToNode(request.args);
        setPhase({
          kind: "started",
          runId: started.run_id,
          taskId: started.task_id ?? request.args.task_id,
          node: started.node ?? request.args.node,
          backend: started.backend ?? request.args.backend,
          cwd: started.cwd ?? request.intendedCwd,
          itemId: started.item_id ?? null,
          waiting: started.waiting ?? null,
          recoveredAfterLostResponse: false,
        });
        invalidateAfterDispatchChange();
      } catch (err) {
        if (err instanceof ApprovalPending) {
          const detail = await fetchApprovalDetail(err.approvalId);
          const validated = validateParkedDispatch(
            detail,
            request,
            agent.startableNodes,
            err.approvalId,
          );
          if (validated.kind === "already_started") {
            setPhase({
              kind: "started",
              runId: validated.runId,
              taskId: request.args.task_id,
              node: validated.bound?.node ?? request.args.node,
              backend: validated.bound?.backend ?? request.args.backend,
              cwd: validated.bound?.nodeCwd ?? request.intendedCwd,
              itemId: null,
              waiting: null,
              recoveredAfterLostResponse: false,
            });
            invalidateAfterDispatchChange();
          } else if (validated.kind === "already_approved") {
            setPhase({
              kind: "approved_not_started",
              data: validated.data,
              error: new Error(
                `Approval #${err.approvalId} is already approved, but no run has started yet.`,
              ),
            });
          } else {
            setPhase({ kind: "preview", data: validated.data, resolveError: null });
          }
          return;
        }
        if (err instanceof ApiError && err.reasonCode === "owner_dispatch_self_approve_disabled") {
          setPhase({
            kind: "disabled_by_config",
            message:
              "Another person must approve starting a run (one-click owner self-approval is turned off in hub settings). No approval was parked.",
          });
          return;
        }
        setPhase({ kind: "configure" });
        setSubmitError(err instanceof Error ? err : new Error(String(err)));
      }
    } catch (err) {
      setPhase({ kind: "configure" });
      setSubmitError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setCheckingTask(false);
      busyRef.current = false;
    }
  }

  async function runReconcile(data: ParkedPreviewData, cause: Error) {
    setPhase({ kind: "reconciling", data, cause });
    try {
      const rec = await reconcileAfterLostDispatchResponse(data);
      if (rec.kind === "started") {
        setPhase({
          kind: "started",
          runId: rec.runId,
          taskId: data.request.args.task_id,
          node: data.bound?.node ?? data.request.args.node,
          backend: data.bound?.backend ?? data.request.args.backend,
          cwd: data.bound?.nodeCwd ?? data.request.intendedCwd,
          itemId: null,
          waiting: null,
          recoveredAfterLostResponse: true,
        });
        invalidateAfterDispatchChange();
      } else if (rec.kind === "approved_not_started") {
        setPhase({
          kind: "approved_not_started",
          data: { ...data, detail: rec.detail },
          error: cause,
        });
      } else if (rec.kind === "still_pending") {
        setPhase({
          kind: "preview",
          data: { ...data, detail: rec.detail },
          resolveError: cause,
        });
      } else if (rec.kind === "unusable") {
        setPhase({
          kind: "unusable",
          data: { ...data, detail: rec.detail },
          status: rec.status,
        });
      } else {
        setPhase({
          kind: "unknown_outcome",
          data,
          cause,
          lookupError: rec.lookupError,
        });
      }
    } catch (err) {
      const lookupError = err instanceof Error ? err : new Error(String(err));
      if (err instanceof ApiError && err.status === 401) {
        void client.invalidateQueries({ queryKey: ["session"] });
      }
      setPhase({
        kind: "unknown_outcome",
        data,
        cause,
        lookupError,
      });
    }
  }

  async function loadReplacementPreview(
    request: FrozenDispatchRequest,
    newApprovalId: number,
    bindingChangedNotice?: ParkedPreviewData["bindingChangedNotice"],
    fallbackError?: Error,
  ) {
    try {
      const newDetail = await fetchApprovalDetail(newApprovalId);
      const validated = validateParkedDispatch(
        newDetail,
        request,
        agent.startableNodes,
        newApprovalId,
        bindingChangedNotice,
      );
      if (validated.kind === "preview") {
        setPhase({ kind: "preview", data: validated.data, resolveError: null });
        return;
      }
      if (validated.kind === "already_approved") {
        setPhase({
          kind: "approved_not_started",
          data: validated.data,
          error:
            fallbackError ??
            new Error(`Approval #${newApprovalId} is already approved, but no run has started yet.`),
        });
        return;
      }
      setPhase({
        kind: "started",
        runId: validated.runId,
        taskId: request.args.task_id,
        node: validated.bound?.node ?? request.args.node,
        backend: validated.bound?.backend ?? request.args.backend,
        cwd: validated.bound?.nodeCwd ?? request.intendedCwd,
        itemId: null,
        waiting: null,
        recoveredAfterLostResponse: false,
      });
      invalidateAfterDispatchChange();
    } catch (fetchErr) {
      setPhase({
        kind: "binding_refresh_failed",
        request,
        oldApprovalId: bindingChangedNotice?.oldApprovalId ?? newApprovalId,
        newApprovalId,
        oldStatus: bindingChangedNotice?.oldStatus ?? "already_expired",
        error: fetchErr instanceof Error ? fetchErr : new Error(String(fetchErr)),
      });
    }
  }

  async function executeFrozenDispatch(data: ParkedPreviewData) {
    setPhase({ kind: "confirming", data, step: "dispatching" });
    try {
      const started = await dispatchTaskToNode(data.request.args);
      setPhase({
        kind: "started",
        runId: started.run_id,
        taskId: started.task_id ?? data.request.args.task_id,
        node: started.node ?? data.request.args.node,
        backend: started.backend ?? data.request.args.backend,
        cwd: started.cwd ?? data.request.intendedCwd,
        itemId: started.item_id ?? null,
        waiting: started.waiting ?? null,
        recoveredAfterLostResponse: false,
      });
      invalidateAfterDispatchChange();
    } catch (err) {
      if (err instanceof ApprovalPending) {
        await loadReplacementPreview(data.request, err.approvalId, undefined, err);
        invalidateAfterDispatchChange();
        return;
      }

      if (
        err instanceof ApiError &&
        (err.reasonCode === "approval_binding_changed" || err.reasonCode === "binding_changed")
      ) {
        const parsed = parseBindingChangedMessage(err.message, data.approvalId);

        if (parsed.newApprovalId === null) {
          // Hub did not park a replacement (e.g., policy_changed_during_admission); keep current pass intact.
          setPhase({ kind: "approved_not_started", data, error: err });
          invalidateAfterDispatchChange();
          return;
        }

        let oldStatus: "revoked" | "already_expired" | "revoke_failed" = "already_expired";
        let revokeError: string | undefined;
        if (!parsed.alreadyExpired) {
          try {
            await resolveApproval({
              id: parsed.oldApprovalId,
              decision: "revoke",
              reason: "Superseded after dispatch binding changed",
            });
            oldStatus = "revoked";
          } catch (revErr) {
            oldStatus = "revoke_failed";
            revokeError = revErr instanceof Error ? revErr.message : String(revErr);
          }
        }
        invalidateAfterDispatchChange();

        await loadReplacementPreview(
          data.request,
          parsed.newApprovalId,
          {
            oldApprovalId: parsed.oldApprovalId,
            changedFields: parsed.changedFields,
            oldStatus,
            revokeError,
          },
          err,
        );
        return;
      }

      if (isNetworkOrServerError(err)) {
        await runReconcile(data, err instanceof Error ? err : new Error(String(err)));
        return;
      }

      setPhase({
        kind: "approved_not_started",
        data,
        error: err instanceof Error ? err : new Error(String(err)),
      });
      invalidateAfterDispatchChange();
    }
  }

  async function handleConfirm(data: ParkedPreviewData, effectiveBlockingIssues: string[]) {
    if (busyRef.current || effectiveBlockingIssues.length > 0) return;
    busyRef.current = true;
    try {
      setPhase({ kind: "confirming", data, step: "resolving" });
      try {
        await resolveApproval({
          id: data.approvalId,
          decision: "approve",
          reason: "Approved via Agents Start",
        });
      } catch (err) {
        if (isNetworkOrServerError(err)) {
          await runReconcile(data, err instanceof Error ? err : new Error(String(err)));
          return;
        }
        setPhase({
          kind: "preview",
          data,
          resolveError: err instanceof Error ? err : new Error(String(err)),
        });
        return;
      }
      await executeFrozenDispatch(data);
    } finally {
      busyRef.current = false;
    }
  }

  async function handleRetryDispatch(data: ParkedPreviewData) {
    if (busyRef.current) return;
    busyRef.current = true;
    try {
      await executeFrozenDispatch(data);
    } finally {
      busyRef.current = false;
    }
  }

  async function handleWithdraw(data: ParkedPreviewData, decision: "deny" | "revoke") {
    if (busyRef.current) return;
    busyRef.current = true;
    setPhase({ kind: "withdrawing", data, decision });
    try {
      await resolveApproval({
        id: data.approvalId,
        decision,
        reason:
          decision === "revoke"
            ? "Withdrawn after dispatch did not start"
            : "Cancelled before start",
      });
      setWithdrawnNotice(
        decision === "revoke"
          ? `Revoked unused approval #${data.approvalId}. Nothing was started.`
          : `Cancelled pending approval #${data.approvalId}. Nothing was started.`,
      );
      setPhase({ kind: "configure" });
      invalidateAfterDispatchChange();
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      if (decision === "revoke") {
        setPhase({ kind: "approved_not_started", data, error });
      } else {
        setPhase({ kind: "preview", data, resolveError: error });
      }
    } finally {
      busyRef.current = false;
    }
  }

  async function handleCheckStatus(data: ParkedPreviewData, cause: Error) {
    if (busyRef.current) return;
    busyRef.current = true;
    try {
      await runReconcile(data, cause);
    } finally {
      busyRef.current = false;
    }
  }

  const taskOptions: Array<{ id: number; label: string }> = [];
  const seenTaskIds = new Set<number>();
  for (const t of agent.claimedTasks) {
    const id = parseTaskId(t.id);
    if (id !== null && !seenTaskIds.has(id)) {
      seenTaskIds.add(id);
      taskOptions.push({ id, label: `#${id} (doing) — ${asText(t.title)}` });
    }
  }
  for (const t of openTasks) {
    const id = parseTaskId(t.id);
    if (id !== null && !seenTaskIds.has(id)) {
      seenTaskIds.add(id);
      taskOptions.push({ id, label: `#${id} (open) — ${asText(t.title)}` });
    }
  }

  const previewBlockingIssues =
    phase.kind === "preview"
      ? (() => {
          const issues = [...phase.data.blockingIssues];
          const liveNow = agent.startableNodes.some(
            (n) => n.node === phase.data.request.args.node && n.live,
          );
          if (!liveNow) {
            issues.push(
              `Node ${phase.data.request.args.node} is now offline; Confirm is disabled until it is online again.`,
            );
          }
          const selfApprovalRefused =
            phase.resolveError instanceof ApiError &&
            phase.resolveError.reasonCode === "self_approval";
          if (selfApprovalRefused) {
            issues.push(
              `Another person must approve approval #${phase.data.approvalId}; your session cannot approve it.`,
            );
          }
          return issues;
        })()
      : [];

  return (
    <section
      aria-label={`Start ${agent.label}`}
      className="rounded-lg border border-line bg-raised p-4 text-sm"
    >
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="font-semibold">Start {agent.label}</h4>
          <p className="mt-0.5 text-xs text-muted">
            Preview shows the exact stored approval payload before anything starts. Confirm approves
            that one run only (never a reusable pass).
          </p>
        </div>
        <button type="button" className="btn" disabled={inFlight} onClick={onClose}>
          Close
        </button>
      </div>

      {phase.kind === "configure" && (
        <form onSubmit={(e) => void handlePark(e)} className="grid gap-3">
          {prefillSkipped.length > 0 && (
            <p role="note" className="rounded border border-warn bg-surface px-3 py-2 text-xs text-warn">
              Pre-filled from the approved plan, except {prefillSkipped.join(", ")} (not currently
              available on this agent&apos;s live nodes). Review before clicking Preview start.
            </p>
          )}
          {withdrawnNotice && (
            <p role="status" className="rounded border border-line bg-surface px-3 py-2 text-xs text-muted">
              {withdrawnNotice}
            </p>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="grid gap-1 text-xs text-muted">
              Task
              <select
                name="start_task_select"
                className="field"
                value={taskOptions.some((t) => String(t.id) === selectedTaskId) ? selectedTaskId : ""}
                onChange={(e) => handleTaskChange(e.target.value)}
              >
                <option value="">Choose a task…</option>
                {taskOptions.map((t) => (
                  <option key={t.id} value={String(t.id)}>
                    {t.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="grid gap-1 text-xs text-muted">
              Or task #
              <input
                type="text"
                name="start_task_id"
                inputMode="numeric"
                className="field"
                value={selectedTaskId}
                placeholder="e.g. 42"
                onChange={(e) => handleTaskChange(e.target.value)}
              />
            </label>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="grid gap-1 text-xs text-muted">
              Node
              <select
                name="start_node"
                className="field"
                value={selectedNode}
                onChange={(e) => handleNodeChange(e.target.value)}
              >
                {agent.startableNodes.length !== 1 && <option value="">Choose a node…</option>}
                {agent.startableNodes.map((n) => (
                  <option key={n.node} value={n.node}>
                    {n.node}
                  </option>
                ))}
              </select>
            </label>

            <label className="grid gap-1 text-xs text-muted">
              Backend
              <select
                name="start_backend"
                className="field"
                value={selectedBackend}
                disabled={availableBackends.length === 0}
                onChange={(e) => {
                  setSelectedBackend(e.target.value);
                  setValidationError(null);
                  setSubmitError(null);
                }}
              >
                {availableBackends.length !== 1 && <option value="">Choose a backend…</option>}
                {availableBackends.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="grid gap-1">
            <label className="grid gap-1 text-xs text-muted">
              Folder
              <select
                name="start_folder"
                className="field"
                value={folderChoices.options.some((o) => o.value === selectedFolder) ? selectedFolder : ""}
                disabled={!activeNodeInfo || folderChoices.options.length === 0}
                onChange={(e) => {
                  setSelectedFolder(e.target.value);
                  setValidationError(null);
                  setSubmitError(null);
                }}
              >
                <option value="">
                  {!activeNodeInfo
                    ? "Choose a node first…"
                    : folderChoices.options.length === 0
                      ? folderChoices.hasFullNodeDetail
                        ? "No folders reported by this node"
                        : "Node summary only — task needs an existing folder"
                      : "Choose a folder…"}
                </option>
                {folderChoices.options.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
            {activeNodeInfo && !folderChoices.hasFullNodeDetail && (
              <p className="text-xs text-muted">
                Node details are summary-only; only tasks with an existing valid folder can be started.
              </p>
            )}
            {folderChoices.existingTaskPath &&
              selectedFolder &&
              normalizePosixPath(folderChoices.existingTaskPath) !== normalizePosixPath(selectedFolder) && (
                <p
                  role="note"
                  className="rounded border border-warn bg-surface px-3 py-2 text-xs text-warn"
                >
                  Confirming this run will update task #{selectedTaskId.trim()}&apos;s saved folder
                  from <code className="font-mono">{folderChoices.existingTaskPath}</code> to{" "}
                  <code className="font-mono">{normalizePosixPath(selectedFolder)}</code>.
                </p>
              )}
          </div>

          <details
            open={initialStart?.timeoutS !== undefined}
            className="rounded border border-line bg-surface px-3 py-2"
          >
            <summary className="cursor-pointer text-xs font-medium text-muted select-none">
              More options
            </summary>
            <div className="mt-2 grid gap-3">
              <label className="grid gap-1 text-xs text-muted">
                Prompt override (optional — leave blank to use task brief)
                <textarea
                  name="start_prompt"
                  rows={3}
                  className="field"
                  value={customPrompt}
                  onChange={(e) => setCustomPrompt(e.target.value)}
                />
              </label>
              <label className="grid gap-1 text-xs text-muted">
                Time limit in seconds (optional, 1–21600)
                <input
                  type="text"
                  name="start_timeout_s"
                  inputMode="numeric"
                  className="field"
                  value={timeoutText}
                  placeholder="default"
                  onChange={(e) => setTimeoutText(e.target.value)}
                />
              </label>
            </div>
          </details>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button type="submit" className="btn btn-primary" disabled={checkingTask}>
              {checkingTask ? "Checking task…" : "Preview start"}
            </button>
          </div>

          {validationError && (
            <p role="alert" className="text-xs text-danger">
              {validationError}
            </p>
          )}
          <Problem error={submitError} />
        </form>
      )}

      {phase.kind === "parking" && (
        <p role="status" className="text-xs text-muted">
          Requesting stored dispatch preview for task #{phase.request.args.task_id} on{" "}
          {phase.request.args.node} ({phase.request.args.backend})…
        </p>
      )}

      {phase.kind === "disabled_by_config" && (
        <div role="alert" className="rounded border border-warn bg-surface p-3 text-xs">
          <p className="font-semibold text-warn">Self-approval is disabled</p>
          <p className="mt-1 text-muted">{phase.message}</p>
        </div>
      )}

      {phase.kind === "preview" && (
        <div className="grid gap-3">
          {phase.data.bindingChangedNotice && (
            <div role="alert" className="rounded border border-warn bg-surface p-3 text-xs">
              <p className="font-semibold text-warn">
                The run inputs changed before start — review the new preview below before confirming.
              </p>
              {phase.data.bindingChangedNotice.changedFields.length > 0 && (
                <p className="mt-1 text-muted">
                  Changed fields: {phase.data.bindingChangedNotice.changedFields.join(", ")}.
                </p>
              )}
              <p className="mt-1 text-muted">
                {phase.data.bindingChangedNotice.oldStatus === "revoked" ? (
                  <>
                    Previous approval #{phase.data.bindingChangedNotice.oldApprovalId} was revoked.
                    New approval #{phase.data.approvalId} is pending your confirmation.
                  </>
                ) : phase.data.bindingChangedNotice.oldStatus === "already_expired" ? (
                  <>
                    Previous approval #{phase.data.bindingChangedNotice.oldApprovalId} expired when
                    policy changed. New approval #{phase.data.approvalId} is pending your
                    confirmation.
                  </>
                ) : (
                  <>
                    Could not revoke previous approval #{phase.data.bindingChangedNotice.oldApprovalId}
                    {phase.data.bindingChangedNotice.revokeError
                      ? ` (${phase.data.bindingChangedNotice.revokeError})`
                      : ""}
                    .{" "}
                    <Link
                      to="/approvals/$id"
                      params={{ id: String(phase.data.bindingChangedNotice.oldApprovalId) }}
                    >
                      Review approval #{phase.data.bindingChangedNotice.oldApprovalId}
                    </Link>
                    .
                  </>
                )}
              </p>
            </div>
          )}

          <p className="text-xs text-muted">
            Approval{" "}
            <Link to="/approvals/$id" params={{ id: String(phase.data.approvalId) }}>
              #{phase.data.approvalId}
            </Link>{" "}
            is parked for task #{phase.data.request.args.task_id}. Confirming approves this exact
            payload once and starts the run.
          </p>

          {phase.data.request.replacesWorktreePath && (
            <p
              role="note"
              className="rounded border border-warn bg-surface px-3 py-2 text-xs text-warn"
            >
              Confirming will update task #{phase.data.request.args.task_id}&apos;s saved folder
              from <code className="font-mono">{phase.data.request.replacesWorktreePath}</code> to{" "}
              <code className="font-mono">{phase.data.request.intendedCwd}</code>.
            </p>
          )}

          <DispatchPreview approval={phase.data.detail} />

          {!phase.data.bound && (
            <details className="rounded border border-line bg-surface p-3 text-xs">
              <summary className="cursor-pointer font-medium text-muted">
                Raw stored arguments
              </summary>
              <pre className="mt-2 overflow-auto font-mono">
                {JSON.stringify(phase.data.detail.payload ?? {}, null, 2)}
              </pre>
            </details>
          )}

          {previewBlockingIssues.length > 0 && (
            <div role="alert" className="rounded border border-danger bg-surface p-3 text-xs">
              <p className="font-semibold text-danger">Confirm is blocked</p>
              <ul className="mt-1 list-disc pl-4 text-danger">
                {previewBlockingIssues.map((issue, idx) => (
                  <li key={idx}>{issue}</li>
                ))}
              </ul>
            </div>
          )}

          {phase.resolveError && (
            <div role="alert" className="rounded border border-danger bg-surface p-3 text-xs">
              {phase.resolveError instanceof ApiError &&
              phase.resolveError.reasonCode === "self_approval" ? (
                <>
                  <p className="font-semibold text-danger">
                    Another person must approve approval #{phase.data.approvalId}.
                  </p>
                  <p className="mt-1 text-muted">
                    {phase.resolveError.message}{" "}
                    <Link to="/approvals/$id" params={{ id: String(phase.data.approvalId) }}>
                      Open approval #{phase.data.approvalId}
                    </Link>
                    .
                  </p>
                </>
              ) : (
                <Problem error={phase.resolveError} />
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              className="btn"
              onClick={() => void handleWithdraw(phase.data, "deny")}
            >
              Withdraw
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={previewBlockingIssues.length > 0}
              onClick={() => void handleConfirm(phase.data, previewBlockingIssues)}
            >
              Confirm &amp; start
            </button>
          </div>
        </div>
      )}

      {phase.kind === "confirming" && (
        <p role="status" className="text-xs text-muted">
          {phase.step === "resolving"
            ? `Approving #${phase.data.approvalId}…`
            : `Starting ${phase.data.request.args.agent} on ${phase.data.request.args.node}…`}
        </p>
      )}

      {phase.kind === "reconciling" && (
        <p role="status" className="text-xs text-muted">
          Response was lost — checking approval #{phase.data.approvalId} and live runs on the hub
          before offering another action…
        </p>
      )}

      {phase.kind === "withdrawing" && (
        <p role="status" className="text-xs text-muted">
          {phase.decision === "revoke"
            ? `Revoking approval #${phase.data.approvalId}…`
            : `Cancelling approval #${phase.data.approvalId}…`}
        </p>
      )}

      {phase.kind === "approved_not_started" && (
        <div role="alert" className="grid gap-3 rounded border border-warn bg-surface p-3 text-xs">
          <div>
            <p className="font-semibold text-warn">
              Approved, not started — approval #{phase.data.approvalId} was approved, but the run did
              not start.
            </p>
            <p className="mt-1 text-muted">{phase.error.message}</p>
          </div>
          {phase.data.bound && <DispatchPreview approval={phase.data.detail} />}
          {phase.data.blockingIssues.length > 0 && (
            <div className="rounded border border-danger bg-raised p-2.5 text-danger">
              <p className="font-semibold">Try again is blocked</p>
              <ul className="mt-1 list-disc pl-4">
                {phase.data.blockingIssues.map((issue, idx) => (
                  <li key={idx}>{issue}</li>
                ))}
              </ul>
            </div>
          )}
          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              className="btn"
              onClick={() => void handleWithdraw(phase.data, "revoke")}
            >
              Withdraw
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={phase.data.blockingIssues.length > 0}
              onClick={() => void handleRetryDispatch(phase.data)}
            >
              Try again
            </button>
          </div>
        </div>
      )}

      {phase.kind === "binding_refresh_failed" && (
        <div role="alert" className="grid gap-3 rounded border border-warn bg-surface p-3 text-xs">
          <div>
            <p className="font-semibold text-warn">
              Run inputs changed and replacement approval #{phase.newApprovalId} could not be loaded.
            </p>
            <p className="mt-1 text-muted">{phase.error.message}</p>
            <p className="mt-1">
              <Link to="/approvals/$id" params={{ id: String(phase.newApprovalId) }}>
                Open approval #{phase.newApprovalId}
              </Link>
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                if (busyRef.current) return;
                busyRef.current = true;
                void loadReplacementPreview(phase.request, phase.newApprovalId, {
                  oldApprovalId: phase.oldApprovalId,
                  changedFields: [],
                  oldStatus: phase.oldStatus,
                }).finally(() => {
                  busyRef.current = false;
                });
              }}
            >
              Retry loading preview
            </button>
          </div>
        </div>
      )}

      {phase.kind === "unknown_outcome" && (
        <div role="alert" className="grid gap-3 rounded border border-warn bg-surface p-3 text-xs">
          <div>
            <p className="font-semibold text-warn">
              Run status unknown — connection was lost and the hub could not be reached.
            </p>
            <p className="mt-1 text-muted">
              Check whether the run started before requesting another Start. ({phase.lookupError.message})
            </p>
            <p className="mt-1 flex flex-wrap gap-3">
              <Link to="/runs">Open runs</Link>
              <Link to="/approvals/$id" params={{ id: String(phase.data.approvalId) }}>
                Open approval #{phase.data.approvalId}
              </Link>
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleCheckStatus(phase.data, phase.cause)}
            >
              Check run status
            </button>
          </div>
        </div>
      )}

      {phase.kind === "unusable" && (
        <div role="status" className="grid gap-2 rounded border border-line bg-surface p-3 text-xs">
          <p className="font-medium">
            Approval #{phase.data.approvalId} is {phase.status} and cannot be used.
          </p>
          <div className="flex justify-end">
            <button
              type="button"
              className="btn"
              onClick={() => setPhase({ kind: "configure" })}
            >
              Start over
            </button>
          </div>
        </div>
      )}

      {phase.kind === "started" && (
        <div
          role="status"
          aria-label={`Started ${agent.label}`}
          className="grid gap-2 rounded border border-ok/60 bg-surface p-3 text-xs"
        >
          <p className="font-semibold text-ok">
            {phase.recoveredAfterLostResponse
              ? `Run ${phase.runId} was already started on the hub.`
              : `Started ${agent.label} on ${phase.node} (${phase.backend}).`}
          </p>
          <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-muted">
            <Link to="/runs/$id" params={{ id: phase.runId }} className="font-mono">
              {phase.runId}
            </Link>
            <span>·</span>
            <Link to="/work" search={{ task: phase.taskId }}>
              #{phase.taskId}
            </Link>
            <span>·</span>
            <span className="font-mono">{phase.cwd}</span>
            {phase.itemId && (
              <>
                <span>·</span>
                <span className="font-mono">item {phase.itemId}</span>
              </>
            )}
          </p>
          {phase.waiting !== null && phase.waiting !== undefined && (
            <p className="text-muted">
              Queued on node — waiting for the node to claim the item.
            </p>
          )}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Hub-dispatched runs & Stop controls (#3467 Part 2)
// ---------------------------------------------------------------------------

function HubDispatchRunsSection({
  agentLabel,
  runs,
  allowStop,
  stopProfileHint,
  stopNotices,
  onStopResult,
  onDismissNotice,
}: {
  agentLabel: string;
  runs: LiveDispatchRun[];
  allowStop: boolean;
  stopProfileHint: string | null;
  stopNotices: StopResultNotice[];
  onStopResult: (notice: StopResultNotice) => void;
  onDismissNotice: (runId: string) => void;
}) {
  return (
    <div className="mt-3" data-slot="hub-dispatch-runs">
      {runs.length > 0 && (
        <>
          <p className="mb-1.5 text-xs font-semibold tracking-wide text-muted uppercase">
            Hub-dispatched runs
          </p>
          <ul className="m-0 grid list-none gap-2 p-0">
            {runs.map((run) => (
              <HubDispatchRunRow
                key={run.runId}
                agentLabel={agentLabel}
                run={run}
                allowStop={allowStop}
                onStopResult={onStopResult}
              />
            ))}
          </ul>
          {stopProfileHint && (
            <p data-slot="stop-profile-note" className="mt-1.5 text-xs text-muted">
              {stopProfileHint}
            </p>
          )}
        </>
      )}
      {stopNotices.length > 0 && (
        <div className="mt-2 grid gap-2">
          {stopNotices.map((notice) => (
            <StopNoticeBox
              key={notice.runId}
              notice={notice}
              onDismiss={() => onDismissNotice(notice.runId)}
            />
          ))}
        </div>
      )}
    </div>
  );
}

function HubDispatchRunRow({
  agentLabel,
  run,
  allowStop,
  onStopResult,
}: {
  agentLabel: string;
  run: LiveDispatchRun;
  allowStop: boolean;
  onStopResult: (notice: StopResultNotice) => void;
}) {
  const client = useQueryClient();
  const stoppingRef = useRef(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [stopping, setStopping] = useState(false);
  const [stopError, setStopError] = useState<Error | null>(null);

  const stopUnconfirmed =
    run.stopState !== null && !run.stopState.confirmed && run.stopState.recorded !== null;
  const alreadyStopping =
    stopUnconfirmed ||
    (run.stopState !== null && !run.stopState.confirmed) ||
    run.terminationOutcome.toLowerCase() === "requested";
  const stopChipLabel = run.stopState && !run.stopState.confirmed ? run.stopState.label : "Stop requested";

  async function handleConfirmStop(e: FormEvent) {
    e.preventDefault();
    if (stoppingRef.current) return;
    stoppingRef.current = true;
    setStopping(true);
    setStopError(null);
    try {
      const res = await cancelDispatchRun({ runId: run.runId, reason });
      onStopResult(describeDispatchCancelResult(res, run));
      setConfirmOpen(false);
      setReason("");
      void client.invalidateQueries({ queryKey: agentsKeys.board() });
      void client.invalidateQueries({ queryKey: taskKeys.all });
    } catch (err) {
      setStopError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setStopping(false);
      stoppingRef.current = false;
    }
  }

  return (
    <li className="rounded border border-line bg-raised px-3 py-2 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <Link to="/runs/$id" params={{ id: run.runId }} className="font-mono">
            {run.runId}
          </Link>
          <span className={stopUnconfirmed ? "chip chip-warn" : "chip chip-ok"}>{run.state}</span>
          {stopUnconfirmed && run.stopState?.recorded && (
            <span className="text-muted">({run.stopState.recorded})</span>
          )}
          {run.taskId !== null && (
            <Link to="/work" search={{ task: run.taskId }}>
              #{run.taskId}
            </Link>
          )}
          {run.harness && <span className="text-muted">{run.harness}</span>}
          {run.evidenceRef && <span className="font-mono text-muted">{run.evidenceRef}</span>}
        </div>

        {(alreadyStopping || allowStop) && (
          <div>
            {alreadyStopping ? (
              <span className="chip chip-warn">{stopChipLabel}</span>
            ) : !confirmOpen ? (
              <button
                type="button"
                className="btn"
                aria-label={`Stop ${run.runId}`}
                onClick={() => {
                  setConfirmOpen(true);
                  setStopError(null);
                }}
              >
                Stop
              </button>
            ) : null}
          </div>
        )}
      </div>

      {confirmOpen && (
        <form
          aria-label={`Confirm stop ${run.runId}`}
          onSubmit={(e) => void handleConfirmStop(e)}
          className="mt-2 grid gap-2 rounded border border-warn/60 bg-surface p-2.5 text-xs"
        >
          <p className="font-medium">
            Stop hub-dispatched run <code className="font-mono">{run.runId}</code> for {agentLabel}?
            Sessions opened outside ua will not be touched.
          </p>
          <label className="grid gap-1 text-muted">
            Reason (optional)
            <input
              type="text"
              name="stop_reason"
              maxLength={200}
              className="field"
              value={reason}
              placeholder="e.g. pausing work"
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              className="btn"
              disabled={stopping}
              onClick={() => setConfirmOpen(false)}
            >
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={stopping}>
              {stopping ? "Stopping…" : "Confirm stop"}
            </button>
          </div>
        </form>
      )}

      {stopError && (
        <div className="mt-2">
          <Problem error={stopError} />
        </div>
      )}
    </li>
  );
}

function StopNoticeBox({
  notice,
  onDismiss,
}: {
  notice: StopResultNotice;
  onDismiss: () => void;
}) {
  const borderClass =
    notice.tone === "ok"
      ? "border-ok/60"
      : notice.tone === "warn"
        ? "border-warn"
        : "border-line";
  const headlineClass =
    notice.tone === "ok" ? "text-ok" : notice.tone === "warn" ? "text-warn" : "text-fg";

  return (
    <div
      role="status"
      aria-label="Stop result"
      className={`rounded border ${borderClass} bg-surface p-2.5 text-xs`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <p className={`font-semibold ${headlineClass}`}>{notice.headline}</p>
        <button type="button" className="btn" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
      {notice.stopped.length > 0 && (
        <div className="mt-1">
          <p className="font-medium text-muted">Stopped / done:</p>
          <ul className="list-disc pl-4 text-muted">
            {notice.stopped.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </div>
      )}
      {notice.notStopped.length > 0 && (
        <div className="mt-1">
          <p className="font-medium text-muted">Not stopped / unchanged:</p>
          <ul className="list-disc pl-4 text-muted">
            {notice.notStopped.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

interface AssignDraftKeys {
  addKey: string;
  updateKey: string;
  messageKey: string;
}

function newAssignDraftKeys(): AssignDraftKeys {
  return {
    addKey: mintActionKey("ui-task-add"),
    updateKey: mintActionKey("ui-task-assign"),
    messageKey: mintActionKey("ui-assign-msg"),
  };
}

interface PendingContinuation {
  taskId: number;
  created: boolean;
  nextStep: "update" | "message";
  body: string;
  toSession?: string;
  updateKey: string;
  messageKey: string;
  error: Error;
}

interface OverrideConfirmation {
  taskId: number;
  taskTitle: string | null;
  warnings: string[];
}

function AgentAssignPanel({
  agent,
  assignNewHint,
  onClose,
}: {
  agent: JoinedAgent;
  assignNewHint: string | null;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const openTasksQuery = useQuery(agentOpenTasksQuery());
  const [mode, setMode] = useState<"existing" | "new">("existing");
  const [selectedTaskId, setSelectedTaskId] = useState("");
  const [note, setNote] = useState("");
  const [title, setTitle] = useState("");
  const [priority, setPriority] = useState<Priority>("med");
  const [project, setProject] = useState("");
  const [notes, setNotes] = useState("");
  const [newMessage, setNewMessage] = useState("");
  const [toSession, setToSession] = useState("");
  const [draftKeys, setDraftKeys] = useState<AssignDraftKeys>(() => newAssignDraftKeys());
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [lookupError, setLookupError] = useState<Error | null>(null);
  const [overrideConfirm, setOverrideConfirm] = useState<OverrideConfirmation | null>(null);
  const [addFailedError, setAddFailedError] = useState<Error | null>(null);
  const [pendingTask, setPendingTask] = useState<PendingContinuation | null>(null);
  const [result, setResult] = useState<AssignResult | null>(null);

  const openTasks = openTasksQuery.data?.tasks ?? [];
  const openTasksTruncated = isTruthy(openTasksQuery.data?.truncated);

  /** Rotate keys only when the user edits the draft or after a finished operation. */
  function markDraftChanged() {
    setDraftKeys(newAssignDraftKeys());
    setValidationError(null);
    setLookupError(null);
    setOverrideConfirm(null);
    setAddFailedError(null);
  }

  function invalidateAfterAssign() {
    void client.invalidateQueries({ queryKey: agentsKeys.board() });
    void client.invalidateQueries({ queryKey: agentsKeys.openTasks() });
    void client.invalidateQueries({ queryKey: agentsKeys.messages(agent.label) });
    void client.invalidateQueries({ queryKey: taskKeys.all });
  }

  function buildAssignBody(taskId: number, taskTitle: string | null, customText: string): string {
    const trimmed = customText.trim();
    if (!trimmed) return defaultAssignMessage(taskId, taskTitle);
    return trimmed.includes(`#${taskId}`) ? trimmed : `Task #${taskId}: ${trimmed}`;
  }

  async function runExistingAssign(taskId: number, taskTitle: string | null) {
    const body = buildAssignBody(taskId, taskTitle, note);
    setSubmitting(true);
    setOverrideConfirm(null);
    setLookupError(null);
    setAddFailedError(null);
    setResult(null);
    try {
      const res = await assignExistingTaskToAgent({
        agent: agent.label,
        taskId,
        taskTitle,
        note: note.trim(),
        toSession: toSession || undefined,
        updateKey: draftKeys.updateKey,
        messageKey: draftKeys.messageKey,
      });
      setResult(res);
      setNote("");
      setPendingTask(null);
      setDraftKeys(newAssignDraftKeys());
      invalidateAfterAssign();
    } catch (err) {
      const wrapped =
        err instanceof AssignStepError
          ? err
          : new AssignStepError(
              "update",
              taskId,
              err instanceof Error ? err : new Error(String(err)),
            );
      setPendingTask({
        taskId,
        created: false,
        nextStep: wrapped.step === "message" ? "message" : "update",
        body,
        toSession: toSession || undefined,
        updateKey: draftKeys.updateKey,
        messageKey: draftKeys.messageKey,
        error: wrapped.causeError,
      });
      if (wrapped.step === "message") {
        invalidateAfterAssign();
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (pendingTask) return;
    setValidationError(null);
    setLookupError(null);
    setAddFailedError(null);
    setResult(null);

    if (mode === "existing") {
      const parsedId = parseCanonicalPositiveInt(selectedTaskId);
      if (parsedId === null) {
        setValidationError("Select an open task or enter a valid positive task number.");
        return;
      }

      // Inspect the task before assigning so we warn when assigning over someone or onto a closed task.
      let taskToCheck = openTasks.find((t) => parseTaskId(t.id) === parsedId) ?? null;
      if (!taskToCheck) {
        setSubmitting(true);
        try {
          taskToCheck = await fetchTaskForAssignCheck(parsedId);
        } catch (err) {
          setLookupError(err instanceof Error ? err : new Error(String(err)));
          setSubmitting(false);
          return;
        }
        setSubmitting(false);
      }

      const warnings = assessTaskAssignmentConflict(taskToCheck, agent.label);
      const taskTitle = asText(taskToCheck.title).trim() || null;
      if (warnings.length > 0) {
        setOverrideConfirm({ taskId: parsedId, taskTitle, warnings });
        return;
      }

      await runExistingAssign(parsedId, taskTitle);
      return;
    }

    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
      setValidationError("Enter a title for the new task.");
      return;
    }

    // Keep the existing draftKeys across retries (including lost responses on task_add).
    setSubmitting(true);
    try {
      const res = await createAndAssignTaskToAgent({
        agent: agent.label,
        title: trimmedTitle,
        priority,
        project: project.trim() || undefined,
        notes: notes.trim() || undefined,
        message: newMessage.trim() || undefined,
        toSession: toSession || undefined,
        addKey: draftKeys.addKey,
        updateKey: draftKeys.updateKey,
        messageKey: draftKeys.messageKey,
      });
      setResult(res);
      setTitle("");
      setNotes("");
      setNewMessage("");
      setPendingTask(null);
      setDraftKeys(newAssignDraftKeys());
      invalidateAfterAssign();
    } catch (err) {
      const wrapped =
        err instanceof AssignStepError
          ? err
          : new AssignStepError("add", null, err instanceof Error ? err : new Error(String(err)));
      if (wrapped.step === "add" || wrapped.taskId === null) {
        // task_add failed or response was lost: keep the exact same draftKeys so retry replays safely.
        setAddFailedError(wrapped.causeError);
      } else {
        // Task already exists on the hub: lock to "continue from the failed step" only.
        const body = buildAssignBody(wrapped.taskId, trimmedTitle, newMessage);
        setPendingTask({
          taskId: wrapped.taskId,
          created: true,
          nextStep: wrapped.step,
          body,
          toSession: toSession || undefined,
          updateKey: draftKeys.updateKey,
          messageKey: draftKeys.messageKey,
          error: wrapped.causeError,
        });
        invalidateAfterAssign();
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleContinuePending() {
    if (!pendingTask) return;
    setSubmitting(true);
    setValidationError(null);
    try {
      const res = await continueAssignFromStep({
        agent: agent.label,
        taskId: pendingTask.taskId,
        created: pendingTask.created,
        nextStep: pendingTask.nextStep,
        body: pendingTask.body,
        toSession: pendingTask.toSession,
        updateKey: pendingTask.updateKey,
        messageKey: pendingTask.messageKey,
      });
      setResult(res);
      setPendingTask(null);
      setTitle("");
      setNotes("");
      setNewMessage("");
      setNote("");
      setDraftKeys(newAssignDraftKeys());
      invalidateAfterAssign();
    } catch (err) {
      const wrapped =
        err instanceof AssignStepError
          ? err
          : new AssignStepError(
              pendingTask.nextStep,
              pendingTask.taskId,
              err instanceof Error ? err : new Error(String(err)),
            );
      setPendingTask({
        ...pendingTask,
        nextStep: wrapped.step === "message" ? "message" : "update",
        error: wrapped.causeError,
      });
      if (wrapped.step === "message") {
        invalidateAfterAssign();
      }
    } finally {
      setSubmitting(false);
    }
  }

  function handleAbandonPending() {
    setPendingTask(null);
    setAddFailedError(null);
    setOverrideConfirm(null);
    setDraftKeys(newAssignDraftKeys());
  }

  return (
    <section
      aria-label={`Assign task to ${agent.label}`}
      className="rounded-lg border border-line bg-raised p-4 text-sm"
    >
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="font-semibold">Assign a task to {agent.label}</h4>
          <p className="mt-0.5 text-xs text-muted">
            Assigns the task to {agent.label} and sends one message naming it. It starts when{" "}
            {agent.label} claims it.
          </p>
        </div>
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </div>

      {pendingTask ? (
        <div className="rounded border border-warn bg-surface p-3 text-sm">
          {pendingTask.nextStep === "update" ? (
            <p className="mb-2 text-warn">
              {pendingTask.created ? (
                <>
                  Task{" "}
                  <Link to="/work" search={{ task: pendingTask.taskId }}>
                    #{pendingTask.taskId}
                  </Link>{" "}
                  was created, but assigning it to {agent.label} did not finish.
                </>
              ) : (
                <>
                  Assigning task{" "}
                  <Link to="/work" search={{ task: pendingTask.taskId }}>
                    #{pendingTask.taskId}
                  </Link>{" "}
                  to {agent.label} did not finish.
                </>
              )}
            </p>
          ) : (
            <p className="mb-2 text-warn">
              Task{" "}
              <Link to="/work" search={{ task: pendingTask.taskId }}>
                #{pendingTask.taskId}
              </Link>{" "}
              is assigned to {agent.label}. It starts when {agent.label} claims it, but the message
              to {agent.label} did not send.
            </p>
          )}
          <Problem error={pendingTask.error} />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="btn btn-primary"
              disabled={submitting}
              onClick={() => void handleContinuePending()}
            >
              {submitting
                ? "Working…"
                : pendingTask.nextStep === "update"
                  ? `Continue assigning task #${pendingTask.taskId}`
                  : `Send message for task #${pendingTask.taskId}`}
            </button>
            <button
              type="button"
              className="btn"
              disabled={submitting}
              onClick={handleAbandonPending}
            >
              Start over
            </button>
          </div>
        </div>
      ) : (
        <>
          <div className="mb-3 flex flex-wrap gap-2" role="tablist" aria-label="Assignment mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "existing"}
              className={mode === "existing" ? "btn btn-primary" : "btn"}
              onClick={() => {
                if (mode !== "existing") {
                  setMode("existing");
                  markDraftChanged();
                }
              }}
            >
              Existing task
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "new"}
              className={mode === "new" ? "btn btn-primary" : "btn"}
              onClick={() => {
                if (mode !== "new") {
                  setMode("new");
                  markDraftChanged();
                }
              }}
            >
              New task
            </button>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="grid gap-3">
            {mode === "existing" ? (
              <>
                {openTasksQuery.isError && (
                  <p role="alert" className="text-xs text-warn">
                    Could not load open tasks ({openTasksQuery.error.message}) — enter a task number
                    directly below.
                  </p>
                )}
                <div className="grid gap-3 sm:grid-cols-3">
                  <label className="grid gap-1 text-xs text-muted sm:col-span-2">
                    Open task
                    <select
                      name="open_task"
                      className="field"
                      value={
                        openTasks.some((t) => String(t.id) === selectedTaskId) ? selectedTaskId : ""
                      }
                      disabled={openTasksQuery.isPending || openTasks.length === 0}
                      onChange={(e) => {
                        setSelectedTaskId(e.target.value);
                        markDraftChanged();
                      }}
                    >
                      <option value="">
                        {openTasksQuery.isPending
                          ? "Loading open tasks…"
                          : openTasks.length === 0
                            ? "No open tasks returned"
                            : "Choose an open task…"}
                      </option>
                      {openTasks.map((t) => {
                        const tid = String(t.id);
                        const nextOwner = asText(t.next_owner).trim();
                        const claimedBy = asText(t.claimed_by).trim();
                        const tag = claimedBy
                          ? ` (claimed by ${claimedBy})`
                          : nextOwner
                            ? ` (assigned to ${nextOwner})`
                            : "";
                        return (
                          <option key={tid} value={tid}>
                            #{tid} · {asText(t.title)}
                            {tag}
                          </option>
                        );
                      })}
                    </select>
                  </label>
                  <label className="grid gap-1 text-xs text-muted">
                    Task #
                    <input
                      type="text"
                      name="task_id"
                      inputMode="numeric"
                      className="field"
                      value={selectedTaskId}
                      placeholder="e.g. 42"
                      onChange={(e) => {
                        setSelectedTaskId(e.target.value);
                        markDraftChanged();
                      }}
                    />
                  </label>
                </div>
                {openTasksTruncated && (
                  <p className="text-xs text-muted">
                    Open tasks list was truncated; enter a task number directly if yours is not
                    listed.
                  </p>
                )}
                <label className="grid gap-1 text-xs text-muted">
                  Message to agent (optional)
                  <textarea
                    name="assign_note"
                    rows={2}
                    className="field"
                    value={note}
                    placeholder="Leave blank to send a default assignment message naming the task."
                    onChange={(e) => {
                      setNote(e.target.value);
                      markDraftChanged();
                    }}
                  />
                </label>
              </>
            ) : (
              <>
                <label className="grid gap-1 text-xs text-muted">
                  Title
                  <input
                    type="text"
                    name="title"
                    className="field"
                    value={title}
                    placeholder="Short one-line summary"
                    onChange={(e) => {
                      setTitle(e.target.value);
                      markDraftChanged();
                    }}
                  />
                </label>
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="grid gap-1 text-xs text-muted">
                    Priority
                    <select
                      name="priority"
                      className="field"
                      value={priority}
                      onChange={(e) => {
                        setPriority(e.target.value as Priority);
                        markDraftChanged();
                      }}
                    >
                      {PRIORITIES.map((p) => (
                        <option key={p} value={p}>
                          {PRIORITY_LABEL[p]}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="grid gap-1 text-xs text-muted">
                    Project (optional)
                    <input
                      type="text"
                      name="project"
                      className="field"
                      value={project}
                      placeholder="default"
                      onChange={(e) => {
                        setProject(e.target.value);
                        markDraftChanged();
                      }}
                    />
                  </label>
                </div>
                <label className="grid gap-1 text-xs text-muted">
                  Notes (optional)
                  <textarea
                    name="notes"
                    rows={3}
                    className="field"
                    value={notes}
                    placeholder="Scope, files, acceptance criteria"
                    onChange={(e) => {
                      setNotes(e.target.value);
                      markDraftChanged();
                    }}
                  />
                </label>
                <label className="grid gap-1 text-xs text-muted">
                  Message to agent (optional)
                  <textarea
                    name="new_assign_message"
                    rows={2}
                    className="field"
                    value={newMessage}
                    placeholder="Leave blank to send a default assignment message naming the new task."
                    onChange={(e) => {
                      setNewMessage(e.target.value);
                      markDraftChanged();
                    }}
                  />
                </label>
              </>
            )}

            {agent.sessions.length > 0 && (
              <details className="rounded border border-line bg-surface px-3 py-2">
                <summary className="cursor-pointer text-xs font-medium text-muted select-none">
                  More options
                </summary>
                <div className="mt-2">
                  <label className="grid gap-1 text-xs text-muted">
                    Deliver notification to
                    <select
                      name="assign_session"
                      className="field"
                      value={toSession}
                      onChange={(e) => {
                        setToSession(e.target.value);
                        markDraftChanged();
                      }}
                    >
                      <option value="">Any session ({agent.label} mailbox)</option>
                      {agent.sessions.map((s) => (
                        <option key={s.id} value={s.id}>
                          Session {s.id} (
                          {asText(s.activity) || (isTruthy(s.live) ? "live" : "quiet")})
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              </details>
            )}

            {validationError && (
              <p role="alert" className="text-xs text-danger">
                {validationError}
              </p>
            )}
            <Problem error={lookupError} />
            <Problem error={addFailedError} />

            {overrideConfirm ? (
              <div
                role="alert"
                aria-label="Confirm reassigning task"
                className="rounded border border-warn bg-surface p-3 text-xs"
              >
                <p className="font-semibold text-warn">Check before assigning:</p>
                <ul className="mt-1 list-disc pl-4 text-fg">
                  {overrideConfirm.warnings.map((w, idx) => (
                    <li key={idx}>{w}</li>
                  ))}
                </ul>
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={submitting}
                    onClick={() =>
                      void runExistingAssign(overrideConfirm.taskId, overrideConfirm.taskTitle)
                    }
                  >
                    {submitting ? "Working…" : `Assign to ${agent.label} anyway`}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={submitting}
                    onClick={() => setOverrideConfirm(null)}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <div className="grid gap-1.5">
                {mode === "new" && assignNewHint && (
                  <p data-slot="assign-new-profile-note" className="text-xs text-warn">
                    {assignNewHint}
                  </p>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={submitting || (mode === "new" && assignNewHint !== null)}
                  >
                    {submitting
                      ? "Working…"
                      : mode === "existing"
                        ? "Assign & message"
                        : "Create, assign & message"}
                  </button>
                </div>
              </div>
            )}
          </form>
        </>
      )}

      {result && (
        <div className="mt-3 grid gap-2">
          <p role="status" className="text-sm font-medium text-ok">
            {result.created ? "Created and assigned " : "Assigned "}
            <Link to="/work" search={{ task: result.taskId }}>
              task #{result.taskId}
            </Link>{" "}
            to {agent.label}. It starts when {agent.label} claims it.
          </p>
          <DeliveryNoticeBox notice={result.delivery} />
        </div>
      )}
    </section>
  );
}

interface ReplyTarget {
  messageId: string;
  conversationId: string;
  fromAgent: string;
  taskId: number | null;
}

function AgentMessagesPanel({
  agent,
  canMessage,
  messageHint,
  onClose,
}: {
  agent: JoinedAgent;
  canMessage: boolean;
  messageHint: string | null;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    staleTime: 60_000,
  });
  const currentIdentity = asText(sessionQuery.data?.identity).trim();
  const messagesQuery = useQuery(agentMessagesQuery(agent.label));
  const bodyRef = useRef<HTMLTextAreaElement | null>(null);
  const [act, setAct] = useState<AgentMessageAct>("request");
  const [toSession, setToSession] = useState("");
  const [taskIdText, setTaskIdText] = useState("");
  const [expectsReply, setExpectsReply] = useState(true);
  const [body, setBody] = useState("");
  const [replyTarget, setReplyTarget] = useState<ReplyTarget | null>(null);
  const [sendKey, setSendKey] = useState<string>(() => mintActionKey("ui-msg"));
  const [showAllMail, setShowAllMail] = useState(false);
  const [sending, setSending] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [sendError, setSendError] = useState<Error | null>(null);
  const [lastDelivery, setLastDelivery] = useState<DeliveryNotice | null>(null);

  /** Rotate `message_id` only after a successful send or when the draft changes. */
  function markDraftChanged() {
    setSendKey(mintActionKey("ui-msg"));
    setValidationError(null);
    setSendError(null);
  }

  function startReply(m: AgentMessageRow, conversationId: string) {
    if (!canReplyToAgentMessage(m, agent.label, currentIdentity)) return;
    const mid = asText(m.message_id).trim();
    const tid = parseTaskId(m.task_id);
    setReplyTarget({
      messageId: mid,
      conversationId,
      fromAgent: asText(m.from_agent).trim() || agent.label,
      taskId: tid,
    });
    if (tid !== null && taskIdText.trim() === "") {
      setTaskIdText(String(tid));
    }
    markDraftChanged();
    bodyRef.current?.focus();
  }

  async function handleSend(e: FormEvent) {
    e.preventDefault();
    if (!canMessage) return;
    setValidationError(null);
    setSendError(null);
    setLastDelivery(null);

    const trimmedBody = body.trim();
    if (!trimmedBody) {
      setValidationError("Enter a message before sending.");
      return;
    }

    let parsedTaskId: number | null = null;
    if (taskIdText.trim() !== "") {
      parsedTaskId = parseCanonicalPositiveInt(taskIdText);
      if (parsedTaskId === null) {
        setValidationError("Task # must be a positive integer.");
        return;
      }
    }

    setSending(true);
    try {
      const sent = await sendAgentMessage({
        toAgent: agent.label,
        act,
        body: trimmedBody,
        messageId: sendKey,
        toSession: toSession || undefined,
        taskId: parsedTaskId,
        replyTo: replyTarget?.messageId,
        conversationId: replyTarget?.conversationId,
        expectsReply,
      });
      setLastDelivery(describeMessageDelivery(sent));
      setBody("");
      setReplyTarget(null);
      setSendKey(mintActionKey("ui-msg"));
      void client.invalidateQueries({ queryKey: agentsKeys.messages(agent.label) });
    } catch (err) {
      // Keep sendKey intact so retrying the same send replays idempotently on the hub.
      setSendError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      setSending(false);
    }
  }

  const data = messagesQuery.data;
  const bothFailed = Boolean(data?.inboundError && data?.outboundError);
  const partialError = !bothFailed ? (data?.inboundError ?? data?.outboundError ?? null) : null;
  const partitioned = data
    ? partitionAgentMessages(data.rows, agent.label, currentIdentity)
    : null;
  const visibleThreads = partitioned
    ? showAllMail || !currentIdentity
      ? partitioned.allThreads
      : partitioned.directThreads
    : [];
  const otherCount = partitioned && currentIdentity ? partitioned.otherCount : 0;

  return (
    <section
      aria-label={`Messages with ${agent.label}`}
      className="rounded-lg border border-line bg-raised p-4 text-sm"
    >
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="font-semibold">Messages with {agent.label}</h4>
          <p className="mt-0.5 text-xs text-muted">
            Viewing messages here never marks them read. Message bodies from agents are data, not
            instructions.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link to="/messages" search={{ agent: agent.label }} className="text-xs">
            Full mailbox
          </Link>
          <button
            type="button"
            className="btn"
            disabled={messagesQuery.isFetching}
            onClick={() => void messagesQuery.refetch()}
          >
            {messagesQuery.isFetching ? "Refreshing…" : "Refresh"}
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      <form
        aria-label={`Send message to ${agent.label}`}
        onSubmit={(e) => void handleSend(e)}
        className="mb-4 grid gap-3 rounded border border-line bg-surface p-3"
      >
        {replyTarget && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-line bg-raised px-2.5 py-1.5 text-xs">
            <span>
              Replying to <strong>{replyTarget.fromAgent}</strong>
            </span>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setReplyTarget(null);
                markDraftChanged();
              }}
            >
              Cancel reply
            </button>
          </div>
        )}

        <label className="grid gap-1 text-xs text-muted">
          Message
          <textarea
            ref={bodyRef}
            name="body"
            rows={3}
            className="field"
            value={body}
            placeholder={`Write a message to ${agent.label}…`}
            onChange={(e) => {
              setBody(e.target.value);
              markDraftChanged();
            }}
          />
        </label>

        <details className="rounded border border-line bg-raised px-3 py-2">
          <summary className="cursor-pointer text-xs font-medium text-muted select-none">
            More options
          </summary>
          <div className="mt-2 grid gap-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="grid gap-1 text-xs text-muted">
                Type
                <select
                  name="act"
                  className="field"
                  value={act}
                  onChange={(e) => {
                    setAct(e.target.value as AgentMessageAct);
                    markDraftChanged();
                  }}
                >
                  {AGENT_MESSAGE_ACTS.map((a) => (
                    <option key={a} value={a}>
                      {MESSAGE_ACT_LABEL[a]}
                    </option>
                  ))}
                </select>
              </label>
              <label className="grid gap-1 text-xs text-muted">
                Task # (optional)
                <input
                  type="text"
                  name="message_task_id"
                  inputMode="numeric"
                  className="field"
                  value={taskIdText}
                  placeholder="none"
                  onChange={(e) => {
                    setTaskIdText(e.target.value);
                    markDraftChanged();
                  }}
                />
              </label>
              {agent.sessions.length > 0 && (
                <label className="grid gap-1 text-xs text-muted">
                  Deliver to
                  <select
                    name="to_session"
                    className="field"
                    value={toSession}
                    onChange={(e) => {
                      setToSession(e.target.value);
                      markDraftChanged();
                    }}
                  >
                    <option value="">Any session ({agent.label} mailbox)</option>
                    {agent.sessions.map((s) => (
                      <option key={s.id} value={s.id}>
                        Session {s.id} (
                        {asText(s.activity) || (isTruthy(s.live) ? "live" : "quiet")})
                      </option>
                    ))}
                  </select>
                </label>
              )}
            </div>
            <label className="flex items-center gap-2 text-xs text-fg">
              <input
                type="checkbox"
                name="expects_reply"
                checked={expectsReply}
                onChange={(e) => {
                  setExpectsReply(e.target.checked);
                  markDraftChanged();
                }}
              />
              <span>Expects reply</span>
            </label>
          </div>
        </details>

        {messageHint && (
          <p data-slot="message-send-profile-note" className="text-xs text-warn">
            {messageHint}
          </p>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={sending || !canMessage}
            title={messageHint ?? undefined}
          >
            {sending ? "Sending…" : replyTarget ? "Send reply" : "Send"}
          </button>
        </div>

        {validationError && (
          <p role="alert" className="text-xs text-danger">
            {validationError}
          </p>
        )}
        <Problem error={sendError} />
        {lastDelivery && <DeliveryNoticeBox notice={lastDelivery} />}
      </form>

      <div>
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h5 className="text-xs font-semibold tracking-wide text-muted uppercase">
            {showAllMail ? `All mail with ${agent.label}` : `Your conversation with ${agent.label}`}
          </h5>
          {otherCount > 0 && (
            <button
              type="button"
              className="btn"
              onClick={() => setShowAllMail((cur) => !cur)}
            >
              {showAllMail ? "Show only our conversation" : `Show all mail (${otherCount} other)`}
            </button>
          )}
        </div>

        {messagesQuery.isPending ? (
          <p role="status" className="text-xs text-muted">
            Loading messages…
          </p>
        ) : bothFailed ? (
          <p role="alert" className="text-xs text-danger">
            Could not load messages: {data?.inboundError?.message ?? data?.outboundError?.message}{" "}
            <button
              type="button"
              className="btn ml-2"
              onClick={() => void messagesQuery.refetch()}
            >
              Try again
            </button>
          </p>
        ) : data ? (
          <>
            {partialError && (
              <p role="alert" className="mb-2 text-xs text-warn">
                Some messages could not be loaded ({partialError.message}); thread view may be
                incomplete.
              </p>
            )}
            {visibleThreads.length === 0 ? (
              <p className="text-xs text-muted">
                {showAllMail
                  ? `No messages with ${agent.label} yet.`
                  : `No messages between you and ${agent.label} yet.`}
              </p>
            ) : (
              <div className="grid gap-3">
                {visibleThreads.map((thread) => (
                  <div
                    key={thread.conversationId}
                    className="rounded border border-line bg-surface p-3"
                  >
                    <p className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                      <span>{threadHeadingLabel(thread.messages)}</span>
                      <span>
                        {thread.messages.length}{" "}
                        {thread.messages.length === 1 ? "message" : "messages"}
                      </span>
                    </p>
                    <ol className="m-0 grid list-none gap-2 p-0">
                      {thread.messages.map((m, idx) => {
                        const mid = asText(m.message_id).trim();
                        const seq = asInt(m.seq);
                        const fromAgent = asText(m.from_agent);
                        const senderKind = normalizeSenderKind(m.sender_kind);
                        const to = formatMessageRecipient(m);
                        const createdAt = asText(m.created_at);
                        const taskId = parseTaskId(m.task_id);
                        const stateBadge = messageStateBadge(m);
                        const allowReply =
                          canMessage && canReplyToAgentMessage(m, agent.label, currentIdentity);
                        return (
                          <li
                            key={mid || `${seq}-${idx}`}
                            className="rounded border border-line bg-raised p-2.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                                <span className="chip">{asText(m.act)}</span>
                                <strong>{fromAgent}</strong>
                                {senderKind && (
                                  <span className="chip" data-sender-kind={senderKind}>
                                    {senderKind}
                                  </span>
                                )}
                                <span className="text-muted">→ {to}</span>
                                <span className={stateBadge.chip}>{stateBadge.label}</span>
                                {taskId !== null && (
                                  <Link to="/work" search={{ task: taskId }}>
                                    #{taskId}
                                  </Link>
                                )}
                              </div>
                              <div className="flex items-center gap-2 text-xs text-muted">
                                {createdAt && (
                                  <time dateTime={createdAt} title={createdAt}>
                                    {formatWhen(createdAt)}
                                  </time>
                                )}
                                {allowReply && (
                                  <button
                                    type="button"
                                    className="btn"
                                    onClick={() => startReply(m, thread.conversationId)}
                                  >
                                    Reply
                                  </button>
                                )}
                              </div>
                            </div>
                            <p className="mt-1.5 text-sm whitespace-pre-wrap break-words">
                              <bdi>{asText(m.body)}</bdi>
                            </p>
                          </li>
                        );
                      })}
                    </ol>
                  </div>
                ))}
              </div>
            )}
          </>
        ) : null}
      </div>
    </section>
  );
}

function DeliveryNoticeBox({ notice }: { notice: DeliveryNotice }) {
  const borderClass =
    notice.tone === "ok"
      ? "border-ok/60"
      : notice.tone === "warn"
        ? "border-warn"
        : "border-line";
  const headlineClass =
    notice.tone === "ok" ? "text-ok" : notice.tone === "warn" ? "text-warn" : "text-fg";

  return (
    <div
      role="status"
      aria-label="Message delivery status"
      className={`rounded border ${borderClass} bg-surface p-3 text-xs`}
    >
      <p className={`font-medium ${headlineClass}`}>{notice.headline}</p>
      {notice.senderKind && (
        <div className="mt-1 flex flex-wrap items-center gap-2 text-muted">
          <span className="chip" data-sender-kind={notice.senderKind}>
            sent as {notice.senderKind}
          </span>
        </div>
      )}
      {notice.details.length > 0 && (
        <ul className="mt-1.5 list-disc pl-4 text-muted">
          {notice.details.map((d, i) => (
            <li key={i}>{d}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function SessionItem({ session }: { session: SessionRow }) {
  const live = isTruthy(session.live);
  const kind = asText(session.kind).trim();
  const taskId = parseTaskId(session.task_id);
  const taskTitle = asText(session.task_title);
  const heartbeat = asText(session.last_heartbeat_at);
  const branch = asText(session.branch);
  const activity = ACTIVITY[asText(session.activity)] ?? {
    label: live ? "live" : "quiet",
    chip: live ? "chip chip-ok" : "chip chip-warn",
  };

  return (
    <li className="rounded border border-line bg-raised px-3 py-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className={activity.chip}>{activity.label}</span>
        {taskId !== null ? (
          <span>
            <Link to="/work" search={{ task: taskId }}>
              #{taskId}
            </Link>
            {taskTitle ? (
              <>
                {" "}
                <bdi className="break-words">{taskTitle}</bdi>
              </>
            ) : null}
          </span>
        ) : (
          <span className="text-muted">No task linked</span>
        )}
      </div>

      <p className="mt-1">
        {session.doing ? (
          <>
            <bdi className="break-words">{session.doing}</bdi>
            {session.doing_at && (
              <span className="ml-2 text-xs text-muted">
                <time dateTime={session.doing_at} title={session.doing_at}>
                  said {formatWhen(session.doing_at)}
                </time>
              </span>
            )}
          </>
        ) : (
          <span className="text-muted">not said</span>
        )}
      </p>

      <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted">
        <span className="font-mono">{session.id}</span>
        {kind && (
          <>
            <span>·</span>
            <span>{kind}</span>
          </>
        )}
        {branch && (
          <>
            <span>·</span>
            <span className="font-mono">{branch}</span>
          </>
        )}
        {heartbeat && (
          <>
            <span>·</span>
            <span>
              heartbeat{" "}
              <time dateTime={heartbeat} title={heartbeat}>
                {formatWhen(heartbeat)}
              </time>
            </span>
          </>
        )}
      </p>
    </li>
  );
}

function LastResultSummary({
  result,
  incomplete,
  truncated,
}: {
  result: AgentLastResult | null;
  incomplete: boolean;
  truncated: boolean;
}) {
  if (truncated) {
    return (
      <p className="text-sm text-warn">
        Last result may be incomplete (completed tasks truncated).
      </p>
    );
  }
  if (!result) {
    return (
      <p className={`text-sm ${incomplete ? "text-warn" : "text-muted"}`}>
        {incomplete ? "Last result unavailable." : "No recent finished run or task."}
      </p>
    );
  }
  if (result.kind === "run") {
    const ok =
      result.outcome === "finished" || result.outcome === "done" || result.outcome === "completed";
    const bad =
      result.outcome === "failed" || result.outcome === "denied" || result.outcome === "expired";
    return (
      <div className="text-sm">
        <div className="flex flex-wrap items-center gap-1.5">
          <Link to="/runs/$id" params={{ id: result.runId }} className="font-mono text-xs">
            {result.runId}
          </Link>
          <span className={`chip ${ok ? "chip-ok" : bad ? "chip-bad" : ""}`}>{result.outcome}</span>
          {result.runKind && <span className="text-xs text-muted">{result.runKind}</span>}
        </div>
        <p className="mt-0.5 text-xs text-muted">
          {result.taskId !== null && (
            <>
              <Link to="/work" search={{ task: result.taskId }}>
                #{result.taskId}
              </Link>
              {result.at ? " · " : ""}
            </>
          )}
          {result.at && (
            <time dateTime={result.at} title={result.at}>
              {formatWhen(result.at)}
            </time>
          )}
        </p>
      </div>
    );
  }
  return (
    <div className="text-sm">
      <div className="flex flex-wrap items-center gap-1.5">
        <Link to="/work" search={{ task: result.taskId }}>
          #{result.taskId}
        </Link>
        <span className="chip chip-ok">{result.status}</span>
      </div>
      {result.title && (
        <p className="mt-0.5 text-xs">
          <bdi className="break-words">{result.title}</bdi>
        </p>
      )}
      {result.at && (
        <p className="mt-0.5 text-xs text-muted">
          <time dateTime={result.at} title={result.at}>
            {formatWhen(result.at)}
          </time>
        </p>
      )}
    </div>
  );
}
