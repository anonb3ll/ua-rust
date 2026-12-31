import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import { dispatchStop } from "./dispatchStop";
import {
  asText,
  formatTaskRunCount,
  isTruthy,
  parseRunsSearch,
  parseTaskId,
  RUN_KINDS,
  RUN_PAGE_SIZE,
  type RunsSearch,
  runListQuery,
} from "./runs";

export function RunsPage({
  search,
  onSearch,
}: {
  search: RunsSearch;
  onSearch: (next: RunsSearch) => void;
}) {
  const [agent, setAgent] = useState(search.agent ?? "");
  const [kind, setKind] = useState(search.kind ?? "");
  const [status, setStatus] = useState(search.status ?? "");

  useEffect(() => {
    setAgent(search.agent ?? "");
    setKind(search.kind ?? "");
    setStatus(search.status ?? "");
  }, [search.agent, search.kind, search.status]);

  const list = useQuery(runListQuery(search.agent, search.kind));

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parseRunsSearch({ agent, kind, status }));
  }

  const allRows = list.data?.runs ?? [];
  const rows = search.status ? allRows.filter((r) => asText(r.status) === search.status) : allRows;
  const truncated = isTruthy(list.data?.truncated);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Runs</h1>
          <p className="mt-1 text-sm text-muted">
            Dispatch runs, sessions, workflow runs and node items, newest first. A lapsed lease or a stale heartbeat
            shows as abandoned.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="btn"
            disabled={list.isFetching}
            onClick={() => void list.refetch()}
          >
            {list.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <form
        aria-label="Filter runs"
        onSubmit={handleSubmit}
        className="mb-4 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Agent
          <input
            type="text"
            name="agent"
            className="field w-44"
            value={agent}
            placeholder="any"
            onChange={(e) => setAgent(e.target.value)}
          />
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Kind
          <select
            name="kind"
            className="field w-36"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          >
            {RUN_KINDS.map((k) => (
              <option key={k || "any"} value={k}>
                {k === "" ? "any" : k}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Status
          <input
            type="text"
            name="status"
            className="field w-40"
            value={status}
            placeholder="any"
            onChange={(e) => setStatus(e.target.value)}
          />
        </label>
        <button type="submit" className="btn btn-primary">
          Apply
        </button>
      </form>

      {list.isError && (
        <p role="alert" className="my-4 text-sm text-danger">
          {list.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void list.refetch()}>
            Try again
          </button>
        </p>
      )}

      {list.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading runs…
        </p>
      ) : !list.isError && list.data ? (
        <>
          {search.status && (
            <p className="my-2 text-sm text-muted">Status matches among the newest {RUN_PAGE_SIZE} runs.</p>
          )}
          {rows.length === 0 ? (
            <p className="my-4 text-sm text-muted">No runs.</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-muted">
                    <th scope="col" className="px-3 py-2 font-medium">Run</th>
                    <th scope="col" className="px-3 py-2 font-medium">Kind</th>
                    <th scope="col" className="px-3 py-2 font-medium">Agent</th>
                    <th scope="col" className="px-3 py-2 font-medium">Status</th>
                    <th scope="col" className="px-3 py-2 font-medium">Outcome</th>
                    <th scope="col" className="px-3 py-2 font-medium">Task</th>
                    <th scope="col" className="px-3 py-2 font-medium">Started</th>
                    <th scope="col" className="px-3 py-2 font-medium">Ended</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const taskId = parseTaskId(r.task_id);
                    const stop = dispatchStop(r);
                    const abandoned = isTruthy(r.abandoned);
                    const abandonReason = asText(r.abandon_reason);
                    const startedAt = asText(r.started_at);
                    const endedAt = asText(r.ended_at);
                    return (
                      <tr
                        key={`${r.kind}:${r.run_id}`}
                        className="border-b border-line last:border-b-0 hover:bg-hover"
                      >
                        <td className="px-3 py-2 font-mono text-xs">
                          <Link to="/runs/$id" params={{ id: r.run_id }}>
                            {r.run_id}
                          </Link>
                        </td>
                        <td className="px-3 py-2">{asText(r.kind)}</td>
                        <td className="px-3 py-2">{asText(r.agent)}</td>
                        <td className="px-3 py-2 whitespace-nowrap">
                          <span className="chip">{asText(r.status)}</span>
                          {abandoned && (
                            <>
                              {" "}
                              <span className="chip chip-bad">
                                abandoned{abandonReason ? `: ${abandonReason}` : ""}
                              </span>
                            </>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          {stop ? (
                            <span className={stop.confirmed ? "chip chip-ok" : "chip chip-warn"}>
                              {stop.label}
                            </span>
                          ) : asText(r.outcome)}
                        </td>
                        <td className="px-3 py-2">
                          {taskId !== null && (
                            <Link to="/work" search={{ task: taskId }}>
                              #{taskId}
                            </Link>
                          )}
                          {formatTaskRunCount(r.task_run_index, r.task_run_count) && (
                            <span className="ml-1.5 text-xs text-muted">
                              ({formatTaskRunCount(r.task_run_index, r.task_run_count)})
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 text-muted">
                          <time dateTime={startedAt || undefined}>{startedAt}</time>
                        </td>
                        <td className="px-3 py-2 text-muted">
                          {stop && endedAt && <span className="block text-xs">Hub record</span>}
                          <time dateTime={endedAt || undefined}>{endedAt}</time>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {truncated && (
            <p className="mt-3 text-sm text-muted">Showing the newest {RUN_PAGE_SIZE} runs.</p>
          )}
        </>
      ) : null}
    </>
  );
}
