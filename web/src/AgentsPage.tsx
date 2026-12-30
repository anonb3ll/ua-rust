import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import {
  type AgentLastResult,
  type AgentStartability,
  type AgentSummaryState,
  agentsBoardQuery,
  agentsDoneTasksQuery,
  buildAgentsBoard,
  type JoinedAgent,
} from "./agents";
import type { SessionRow } from "./coord";
import { type LiveState, useAgentsLive } from "./live";
import { asText, isTruthy, parseTaskId } from "./runs";
import { timeAgo } from "./time";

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
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Agents</h1>
          <p className="mt-1 text-sm text-muted">
            One view per agent: current work, activity, what waits on you, last result, and whether
            ua can start it.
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
                          {board.offline.map((agent) => {
                            const summary = SUMMARY_BADGE[agent.summaryState];
                            return (
                              <tr
                                key={agent.label}
                                className="border-b border-line last:border-b-0 hover:bg-hover"
                              >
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
                                    <span className="block text-xs text-muted">
                                      {agent.startability.detail}
                                    </span>
                                  )}
                                </td>
                                <td className="px-2 py-2">
                                  <LastResultSummary
                                    result={agent.lastResult}
                                    incomplete={board.lastResultIncomplete}
                                    truncated={board.doneTasksTruncated}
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
                                <td className="px-2 py-2" data-slot="agent-actions" />
                              </tr>
                            );
                          })}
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
  const summary = SUMMARY_BADGE[agent.summaryState];
  const metaParts = [agent.kind, agent.host].filter(Boolean);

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
                <p className="text-sm text-warn">Could not check open questions or approvals.</p>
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
              <p className="mt-1 text-xs text-warn">Some wait checks failed; list may be incomplete.</p>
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
        className="mt-3 flex flex-wrap items-center gap-2 empty:mt-0"
      />
    </article>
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
