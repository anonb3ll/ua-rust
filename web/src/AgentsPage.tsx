import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { agentsPanelsQuery, asInt } from "./coord";
import { asText, isTruthy, parseTaskId } from "./runs";
import { timeAgo } from "./time";

const ACTIVITY: Record<string, { label: string; chip: string }> = {
  working: { label: "working", chip: "chip chip-ok" },
  waiting: { label: "waiting", chip: "chip" },
  waiting_on_person: { label: "waits for a person", chip: "chip chip-warn" },
  quiet: { label: "quiet", chip: "chip chip-warn" },
  ended: { label: "ended", chip: "chip" },
};

function livenessChipClass(status: string): string {
  const lower = status.toLowerCase();
  if (lower === "live" || lower === "online" || lower === "active") return "chip chip-ok";
  if (lower === "stale" || lower === "quiet" || lower === "idle") return "chip chip-warn";
  if (lower === "offline" || lower === "dead") return "chip chip-bad";
  return "chip";
}

export function AgentsPage() {
  const panels = useQuery(agentsPanelsQuery());
  const agentsPanel = panels.data?.agents;
  const sessionsPanel = panels.data?.sessions;
  const agents = agentsPanel?.ok ? (agentsPanel.data.agents ?? []) : [];
  const sessions = sessionsPanel?.ok ? (sessionsPanel.data.sessions ?? []) : [];

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Agents and sessions</h1>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/agents" className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={panels.isFetching}
            onClick={() => void panels.refetch()}
          >
            {panels.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      {panels.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading agents and sessions…
        </p>
      ) : (
        <div className="grid gap-6">
          <section aria-labelledby="roster-h">
            <h2 id="roster-h" className="mb-2 text-lg font-semibold">
              Roster
            </h2>
            {agentsPanel && !agentsPanel.ok ? (
              <p role="alert" className="my-3 text-sm text-danger">
                {agentsPanel.error.message}{" "}
                <button type="button" className="btn ml-2" onClick={() => void panels.refetch()}>
                  Try again
                </button>
              </p>
            ) : agents.length === 0 ? (
              <p className="my-3 text-sm text-muted">
                No agent has been seen yet. Ask your administrator to connect each assistant to
                this workspace with its own account.{" "}
                <Link to="/work" search={{ example: "welcome" }}>
                  Try a connection check and a sample task
                </Link>
                .
              </p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-3 py-2 font-medium">Agent</th>
                      <th scope="col" className="px-3 py-2 font-medium">Liveness</th>
                      <th scope="col" className="px-3 py-2 font-medium">Kind</th>
                      <th scope="col" className="px-3 py-2 font-medium">Host</th>
                      <th scope="col" className="px-3 py-2 font-medium">Last seen</th>
                      <th scope="col" className="px-3 py-2 font-medium">Open sessions</th>
                      <th scope="col" className="px-3 py-2 font-medium">Active tasks</th>
                    </tr>
                  </thead>
                  <tbody>
                    {agents.map((a) => {
                      const status = asText(a.status);
                      const lastSeen = asText(a.last_seen);
                      return (
                        <tr
                          key={a.label}
                          className="border-b border-line last:border-b-0 hover:bg-hover"
                        >
                          <td className="px-3 py-2">
                            <strong>{a.label}</strong>
                          </td>
                          <td className="px-3 py-2">
                            <span className={livenessChipClass(status)}>{status}</span>
                          </td>
                          <td className="px-3 py-2">{asText(a.kind)}</td>
                          <td className="px-3 py-2">{asText(a.host)}</td>
                          <td className="px-3 py-2 text-muted">
                            <time dateTime={lastSeen || undefined}>{lastSeen}</time>
                          </td>
                          <td className="px-3 py-2">{asInt(a.open_sessions)}</td>
                          <td className="px-3 py-2">{asInt(a.active_tasks)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section aria-labelledby="sessions-h">
            <h2 id="sessions-h" className="mb-2 text-lg font-semibold">
              Open sessions
            </h2>
            {sessionsPanel && !sessionsPanel.ok ? (
              <p role="alert" className="my-3 text-sm text-danger">
                {sessionsPanel.error.message}{" "}
                <button type="button" className="btn ml-2" onClick={() => void panels.refetch()}>
                  Try again
                </button>
              </p>
            ) : sessions.length === 0 ? (
              <p className="my-3 text-sm text-muted">No open sessions.</p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-3 py-2 font-medium">Session</th>
                      <th scope="col" className="px-3 py-2 font-medium">Agent</th>
                      <th scope="col" className="px-3 py-2 font-medium">Kind</th>
                      <th scope="col" className="px-3 py-2 font-medium">Status</th>
                      <th scope="col" className="px-3 py-2 font-medium">Doing</th>
                      <th scope="col" className="px-3 py-2 font-medium">Task</th>
                      <th scope="col" className="px-3 py-2 font-medium">Branch</th>
                      <th scope="col" className="px-3 py-2 font-medium">Heartbeat</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((s) => {
                      const live = isTruthy(s.live);
                      const taskId = parseTaskId(s.task_id);
                      const taskTitle = asText(s.task_title);
                      const heartbeat = asText(s.last_heartbeat_at);
                      const activity = ACTIVITY[asText(s.activity)] ?? {
                        label: live ? "live" : "quiet",
                        chip: live ? "chip chip-ok" : "chip chip-warn",
                      };
                      return (
                        <tr
                          key={s.id}
                          className="border-b border-line last:border-b-0 hover:bg-hover"
                        >
                          <td className="px-3 py-2 font-mono text-xs">{s.id}</td>
                          <td className="px-3 py-2">{asText(s.agent)}</td>
                          <td className="px-3 py-2">{asText(s.kind)}</td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <span className="chip">{asText(s.status)}</span>{" "}
                            <span className={activity.chip}>{activity.label}</span>
                          </td>
                          <td className="max-w-80 px-3 py-2">
                            {s.doing ? (
                              <>
                                <bdi className="break-words">{s.doing}</bdi>
                                {s.doing_at && (
                                  <time
                                    className="block text-xs text-muted"
                                    dateTime={s.doing_at}
                                    title={s.doing_at}
                                  >
                                    said {timeAgo(s.doing_at)}
                                  </time>
                                )}
                              </>
                            ) : (
                              <span className="text-muted">not said</span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            {taskId !== null && (
                              <>
                                <Link to="/work" search={{ task: taskId }}>
                                  #{taskId}
                                </Link>
                                {taskTitle ? ` ${taskTitle}` : ""}
                              </>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs">{asText(s.branch)}</td>
                          <td className="px-3 py-2 text-muted">
                            <time dateTime={heartbeat || undefined}>{heartbeat}</time>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </>
  );
}
