import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { isRoutinePaused, RECENT_FIRES, routinesListQuery } from "./routines";
import { asText, parseTaskId } from "./runs";

export function RoutinesPage() {
  const list = useQuery(routinesListQuery());
  const routines = list.data?.routines ?? [];

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Routines</h1>
          <p className="mt-1 text-sm text-muted">
            Each routine with its newest {RECENT_FIRES} fire receipts. A created fire opens a task and may run the
            routine's workflow.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/routines" className="text-sm">
            Classic view
          </a>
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
          Loading routines…
        </p>
      ) : !list.isError && list.data ? (
        routines.length === 0 ? (
          <p className="my-4 text-sm text-muted">No routines.</p>
        ) : (
          <div className="grid gap-4">
            {routines.map((r) => {
              const paused = isRoutinePaused(r);
              const schedule = asText(r.schedule);
              const workflow = asText(r.workflow);
              const fires = r.recent_runs ?? [];
              return (
                <section
                  key={r.id}
                  id={`routine-${r.id}`}
                  aria-labelledby={`routine-${r.id}-h`}
                  className="rounded-lg border border-line bg-surface p-4"
                >
                  <h2 id={`routine-${r.id}-h`} className="text-lg font-semibold">
                    #{r.id} {r.title}
                  </h2>
                  <p className="mt-1 flex flex-wrap items-center gap-1.5 text-sm">
                    <span className="chip">{asText(r.trigger)}</span>
                    {schedule && <span className="font-mono text-xs">{schedule}</span>}
                    {paused ? (
                      <span className="chip chip-warn">paused</span>
                    ) : (
                      <span className="chip chip-ok">active</span>
                    )}
                    <span className="text-muted">
                      · owner {asText(r.owner)} · project {asText(r.project)}
                      {workflow ? ` · workflow ${workflow}` : ""}
                    </span>
                  </p>

                  {fires.length === 0 ? (
                    <p className="mt-3 text-sm text-muted">No fires yet.</p>
                  ) : (
                    <div className="mt-3 overflow-x-auto rounded-md border border-line">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-3 py-2 font-medium">Fire</th>
                            <th scope="col" className="px-3 py-2 font-medium">Scheduled for</th>
                            <th scope="col" className="px-3 py-2 font-medium">Status</th>
                            <th scope="col" className="px-3 py-2 font-medium">Reason</th>
                            <th scope="col" className="px-3 py-2 font-medium">Task</th>
                            <th scope="col" className="px-3 py-2 font-medium">Workflow run</th>
                          </tr>
                        </thead>
                        <tbody>
                          {fires.map((f) => {
                            const scheduledFor = asText(f.scheduled_for);
                            const taskId = parseTaskId(f.task_id);
                            const workflowRunId = asText(f.workflow_run_id);
                            const workflowStatus = asText(f.workflow_status);
                            return (
                              <tr
                                key={f.id}
                                className="border-b border-line last:border-b-0 hover:bg-hover"
                              >
                                <td className="px-3 py-2">{f.id}</td>
                                <td className="px-3 py-2 text-muted">
                                  <time dateTime={scheduledFor || undefined}>{scheduledFor}</time>
                                </td>
                                <td className="px-3 py-2">
                                  <span className="chip">{asText(f.status)}</span>
                                </td>
                                <td className="px-3 py-2">{asText(f.reason)}</td>
                                <td className="px-3 py-2">
                                  {taskId !== null && (
                                    <Link to="/work" search={{ task: taskId }}>
                                      #{taskId}
                                    </Link>
                                  )}
                                </td>
                                <td className="px-3 py-2 whitespace-nowrap">
                                  {workflowRunId && (
                                    <>
                                      <Link
                                        to="/runs/$id"
                                        params={{ id: workflowRunId }}
                                        className="font-mono text-xs"
                                      >
                                        {workflowRunId}
                                      </Link>
                                      {workflowStatus && (
                                        <>
                                          {" "}
                                          <span className="chip">{workflowStatus}</span>
                                        </>
                                      )}
                                    </>
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              );
            })}
          </div>
        )
      ) : null}
    </>
  );
}
