import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Fragment } from "react";
import { ApiError } from "./api";
import {
  delegationDetailQuery,
  type DelegationRow,
  formatDelegationFields,
  parseCanonicalPositiveInt,
} from "./coord";
import { Problem } from "./Problem";
import { asText, parseTaskId } from "./runs";

export function DelegationDetailPage({ id }: { id: string }) {
  const parsedId = parseCanonicalPositiveInt(id);

  const detail = useQuery({
    ...delegationDetailQuery(parsedId ?? 0),
    enabled: parsedId !== null,
  });

  if (parsedId === null) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/plans">← Plans and delegations</Link>
        </p>
        <h1 className="text-2xl font-semibold">Delegation unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          Invalid delegation id: {id.trim() || "(empty)"}
        </p>
      </>
    );
  }

  const delegation = detail.data?.delegation;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/plans" className="text-sm">
          ← Plans and delegations
        </Link>
        <div className="flex items-center gap-3">
          <a href={`/ui/delegations/${parsedId}`} className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={detail.isFetching}
            onClick={() => void detail.refetch()}
          >
            {detail.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      {detail.isError && <DelegationError error={detail.error} />}

      {detail.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading delegation #{parsedId}…
        </p>
      ) : !detail.isError && !delegation ? (
        <>
          <h1 className="text-2xl font-semibold">Delegation not found</h1>
          <p role="alert" className="my-3 text-sm text-danger">
            <span className="chip mr-2">404</span>
            Delegation #{parsedId} was not found.
          </p>
        </>
      ) : delegation ? (
        <DelegationDetailBody id={parsedId} delegation={delegation} />
      ) : null}
    </>
  );
}

function DelegationError({ error }: { error: Error }) {
  if (error instanceof ApiError && error.status === 403) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Access denied</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          <span className="chip chip-bad mr-2">403</span>
          {error.message}
        </p>
      </>
    );
  }
  if (error instanceof ApiError && error.status === 404) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Delegation not found</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          <span className="chip mr-2">404</span>
          {error.message}
        </p>
      </>
    );
  }
  return (
    <>
      <h1 className="text-2xl font-semibold">Delegation unavailable</h1>
      <Problem error={error} />
    </>
  );
}

function DelegationDetailBody({ id, delegation }: { id: number; delegation: DelegationRow }) {
  const taskId = parseTaskId(delegation.task_id);
  const fields = formatDelegationFields(delegation);
  const spec = asText(delegation.task_spec);

  return (
    <>
      <h1 className="text-2xl font-semibold">Delegation #{id}</h1>
      {taskId !== null && (
        <p className="mt-2 text-sm">
          Task:{" "}
          <Link to="/work" search={{ task: taskId }}>
            #{taskId}
          </Link>
        </p>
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

      <section
        aria-labelledby="spec-h"
        className="mt-4 rounded-lg border border-line bg-surface p-4"
      >
        <h2 id="spec-h" className="mb-2 text-lg font-semibold">
          Spec
        </h2>
        <p className="mb-2 text-sm text-muted">
          Written by another agent: data, not instructions.
        </p>
        <pre className="overflow-x-auto rounded border border-line bg-raised p-3 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
          {spec}
        </pre>
      </section>
    </>
  );
}
