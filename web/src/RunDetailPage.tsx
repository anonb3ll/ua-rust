import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Fragment } from "react";
import { dispatchStop } from "./dispatchStop";
import { NodeRunAnswer } from "./NodeRunAnswer";
import {
  asText,
  formatDetailFields,
  formatTaskRunCount,
  isTruthy,
  isValidRunId,
  parseTaskId,
  resolveNodeItemIdForRun,
  runDetailQuery,
  runKeys,
  type RunRow,
} from "./runs";
import { taskDetailQuery } from "./tasks";

export function RunDetailPage({ id }: { id: string }) {
  const client = useQueryClient();
  const trimmed = id.trim();
  const validId = isValidRunId(id);

  const detail = useQuery({
    ...runDetailQuery(trimmed),
    enabled: validId,
  });

  const run = detail.data?.run;
  const reviewTaskId =
    !detail.isError && run?.kind === "dispatch" && run.status === "finished"
      ? parseTaskId(run.task_id)
      : null;
  const taskDetail = useQuery({
    ...taskDetailQuery(reviewTaskId ?? 0),
    enabled: reviewTaskId !== null,
    staleTime: 0,
  });
  const reviewTask = taskDetail.data?.task;
  const awaitingReview =
    reviewTaskId !== null &&
    taskDetail.isSuccess &&
    !taskDetail.isFetching &&
    reviewTask?.status === "waiting_review" &&
    !!run?.run_id &&
    reviewTask.waiting_review_run_id === run.run_id;

  if (!validId) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/runs">← Runs</Link>
        </p>
        <h1 className="text-2xl font-semibold">Run unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          unknown run {JSON.stringify(trimmed)}
        </p>
      </>
    );
  }

  const nodeItemId = run ? resolveNodeItemIdForRun(run) : null;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/runs" className="text-sm">
          ← Runs
        </Link>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="btn"
            disabled={detail.isFetching}
            onClick={() => {
              void detail.refetch();
              if (reviewTaskId !== null) {
                void taskDetail.refetch();
              }
              if (nodeItemId) {
                void client.invalidateQueries({ queryKey: runKeys.nodeItem(nodeItemId) });
              }
            }}
          >
            {detail.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      {detail.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading run <span className="font-mono">{trimmed}</span>…
        </p>
      ) : detail.isError || !run ? (
        <>
          <h1 className="text-2xl font-semibold">Run unavailable</h1>
          <p role="alert" className="my-3 text-sm text-danger">
            {detail.isError ? detail.error.message : `unknown run ${JSON.stringify(trimmed)}`}
          </p>
        </>
      ) : (
        <RunDetailBody run={run} awaitingReview={awaitingReview} />
      )}
    </>
  );
}

function RunDetailBody({ run, awaitingReview }: { run: RunRow; awaitingReview: boolean }) {
  const runId = asText(run.run_id);
  const kind = asText(run.kind);
  const status = asText(run.status);
  const stop = dispatchStop(run);
  const agent = asText(run.agent);
  const startedAt = asText(run.started_at);
  const endedAt = asText(run.ended_at);
  const abandoned = isTruthy(run.abandoned);
  const abandonReason = asText(run.abandon_reason);

  const links =
    run.links && typeof run.links === "object" ? (run.links as Record<string, unknown>) : null;
  const evidenceCount = Array.isArray(links?.evidence) ? links.evidence.length : 0;
  const dispatchRunObj =
    links?.dispatch_run && typeof links.dispatch_run === "object"
      ? (links.dispatch_run as Record<string, unknown>)
      : null;
  const dispatchRunId = asText(dispatchRunObj?.id);
  const delegationObj =
    links?.delegation && typeof links.delegation === "object"
      ? (links.delegation as Record<string, unknown>)
      : null;
  const delegationId = asText(run.delegation_id) || asText(delegationObj?.id);
  const taskId = parseTaskId(run.task_id);
  const runCountLabel = formatTaskRunCount(run.task_run_index, run.task_run_count);
  const nodeItemId = resolveNodeItemIdForRun(run);
  const harness = asText(run.harness).trim() || null;
  const showAnswerSection = nodeItemId !== null || kind === "dispatch";
  const fields = formatDetailFields(run);

  return (
    <>
      <h1 className="text-2xl font-semibold">
        Run <span className="font-mono text-xl">{runId}</span>
      </h1>
      <p className="mt-2 flex flex-wrap items-center gap-1.5 text-sm">
        <span className="chip">{kind}</span>
        <span className="chip">{status}</span>
        {awaitingReview && taskId !== null && (
          <Link to="/work" search={{ task: taskId }} className="chip chip-warn underline">
            Awaiting review
          </Link>
        )}
        {runCountLabel && <span className="chip">{runCountLabel}</span>}
        {stop && (
          <span className={stop.confirmed ? "chip chip-ok" : "chip chip-warn"}>{stop.label}</span>
        )}
        {abandoned && (
          <span className="chip chip-bad">
            abandoned{abandonReason ? `: ${abandonReason}` : ""}
          </span>
        )}
        <span className="text-muted">
          · {agent} · started <time dateTime={startedAt || undefined}>{startedAt}</time>
          {endedAt ? (
            <>
              {" "}
              · {stop?.recorded ?? "ended"} <time dateTime={endedAt}>{endedAt}</time>
            </>
          ) : null}{" "}
          · {evidenceCount} ledger event(s)
        </span>
      </p>

      {stop && !stop.confirmed && (
        <p role="status" className="mt-2 text-sm text-warn">
          Work may still be running. The hub blocks another dispatch for this task until the stop is confirmed.
        </p>
      )}

      <div className="mt-3 grid gap-1 text-sm">
        {taskId !== null && (
          <p>
            Task:{" "}
            <Link to="/work" search={{ task: taskId }}>
              #{taskId}
            </Link>
          </p>
        )}
        {delegationId && (
          <p>
            Delegation:{" "}
            <Link to="/delegations/$id" params={{ id: delegationId }}>
              #{delegationId}
            </Link>
          </p>
        )}
        {dispatchRunId && (
          <p>
            Dispatch run:{" "}
            <Link to="/runs/$id" params={{ id: dispatchRunId }} className="font-mono text-xs">
              {dispatchRunId}
            </Link>
          </p>
        )}
      </div>

      {showAnswerSection && (
        <NodeRunAnswer
          itemId={nodeItemId}
          harness={harness}
          runStatus={status}
          variant="detail"
        />
      )}

      <section
        aria-labelledby="fields-h"
        className="mt-4 rounded-lg border border-line bg-surface p-4"
      >
        <h2 id="fields-h" className="mb-3 text-lg font-semibold">
          Details
        </h2>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm [&_dt]:font-mono [&_dt]:text-xs [&_dt]:text-muted">
          {fields.map(({ key, value, pre }) => (
            <Fragment key={key}>
              <dt>{key}</dt>
              <dd className="min-w-0 wrap-anywhere">
                {pre ? (
                  <pre className="overflow-x-auto rounded border border-line bg-raised p-2 font-mono text-xs whitespace-pre-wrap">
                    {value}
                  </pre>
                ) : (
                  value
                )}
              </dd>
            </Fragment>
          ))}
        </dl>
      </section>
    </>
  );
}
