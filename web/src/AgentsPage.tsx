import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, Fragment, useRef, useState } from "react";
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
  type AssignResult,
  AssignStepError,
  assessTaskAssignmentConflict,
  assignExistingTaskToAgent,
  buildAgentsBoard,
  canReplyToAgentMessage,
  continueAssignFromStep,
  createAndAssignTaskToAgent,
  type DeliveryNotice,
  defaultAssignMessage,
  describeMessageDelivery,
  fetchTaskForAssignCheck,
  type JoinedAgent,
  mintActionKey,
  partitionAgentMessages,
  sendAgentMessage,
} from "./agents";
import { fetchSession } from "./api";
import {
  asInt,
  formatMessageRecipient,
  normalizeSenderKind,
  parseCanonicalPositiveInt,
  type SessionRow,
} from "./coord";
import { type LiveState, useAgentsLive } from "./live";
import { Problem } from "./Problem";
import { asText, isTruthy, parseTaskId } from "./runs";
import { PRIORITIES, PRIORITY_LABEL, type Priority, taskKeys } from "./tasks";
import { timeAgo } from "./time";

type AgentActionPanel = "assign" | "message" | null;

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

export function AgentsPage() {
  const client = useQueryClient();
  const live = useAgentsLive(client);
  const query = useQuery(agentsBoardQuery());
  const doneTasksQuery = useQuery(agentsDoneTasksQuery());
  const board = query.data ? buildAgentsBoard(query.data, doneTasksQuery.data) : null;
  const isFetching = query.isFetching || doneTasksQuery.isFetching;
  const totalAgents = board ? board.active.length + board.offline.length : 0;
  const waitingCount = board
    ? board.active.filter((a) => a.summaryState === "waiting_on_person").length
    : 0;

  function handleRefresh() {
    void query.refetch();
    void doneTasksQuery.refetch();
    void client.invalidateQueries({ queryKey: agentsKeys.messagesAll() });
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Agents</h1>
          <p className="mt-1 text-sm text-muted">
            One view per agent: current work, activity, what waits on you, last result, whether ua
            can start it, and direct task assignment and messaging.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <span
            role="status"
            className={`text-sm ${live === "live" ? "text-ok" : live === "connecting" ? "text-muted" : "text-warn"}`}
          >
            {LIVE_LABEL[live]}
          </span>
          <a href="/ui/agents" className="text-sm">
            Classic view
          </a>
          <button type="button" className="btn" disabled={isFetching} onClick={handleRefresh}>
            {isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      {query.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading agents…
        </p>
      ) : board ? (
        <div className="grid gap-6">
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
                    {board.active.map((agent) => (
                      <AgentCard
                        key={agent.label}
                        agent={agent}
                        sessionsFailed={board.sessionsFailed}
                        doingTasksFailed={board.doingTasksFailed}
                        waitStatusIncomplete={board.waitStatusIncomplete}
                        lastResultIncomplete={board.lastResultIncomplete}
                        doneTasksTruncated={board.doneTasksTruncated}
                      />
                    ))}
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
  lastResultIncomplete,
  doneTasksTruncated,
}: {
  agent: JoinedAgent;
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
              <AgentAssignPanel agent={agent} onClose={() => setOpenPanel(null)} />
            ) : (
              <AgentMessagesPanel agent={agent} onClose={() => setOpenPanel(null)} />
            )}
          </td>
        </tr>
      )}
    </Fragment>
  );
}

function AgentCard({
  agent,
  sessionsFailed,
  doingTasksFailed,
  waitStatusIncomplete,
  lastResultIncomplete,
  doneTasksTruncated,
}: {
  agent: JoinedAgent;
  sessionsFailed: boolean;
  doingTasksFailed: boolean;
  waitStatusIncomplete: boolean;
  lastResultIncomplete: boolean;
  doneTasksTruncated: boolean;
}) {
  const [openPanel, setOpenPanel] = useState<AgentActionPanel>(null);
  const summary = SUMMARY_BADGE[agent.summaryState];
  const metaParts = [agent.kind, agent.host].filter(Boolean);

  function toggle(panel: Exclude<AgentActionPanel, null>) {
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
          onClick={() => toggle("assign")}
        >
          Assign task
        </button>
        <button
          type="button"
          className={openPanel === "message" ? "btn btn-primary" : "btn"}
          aria-expanded={openPanel === "message"}
          onClick={() => toggle("message")}
        >
          Message
        </button>
      </div>

      {openPanel === "assign" && (
        <div className="mt-3">
          <AgentAssignPanel agent={agent} onClose={() => setOpenPanel(null)} />
        </div>
      )}
      {openPanel === "message" && (
        <div className="mt-3">
          <AgentMessagesPanel agent={agent} onClose={() => setOpenPanel(null)} />
        </div>
      )}
    </article>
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

function AgentAssignPanel({ agent, onClose }: { agent: JoinedAgent; onClose: () => void }) {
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
              <div className="flex flex-wrap items-center gap-2">
                <button type="submit" className="btn btn-primary" disabled={submitting}>
                  {submitting
                    ? "Working…"
                    : mode === "existing"
                      ? "Assign & message"
                      : "Create, assign & message"}
                </button>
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

function AgentMessagesPanel({ agent, onClose }: { agent: JoinedAgent; onClose: () => void }) {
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

        <div className="flex flex-wrap items-center justify-end gap-2">
          <button type="submit" className="btn btn-primary" disabled={sending}>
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
                        const allowReply = canReplyToAgentMessage(m, agent.label, currentIdentity);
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
