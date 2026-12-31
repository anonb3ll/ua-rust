import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ApiError } from "./api";
import { asInt, planDetailQuery, type PlanGetResponse } from "./coord";
import { Problem } from "./Problem";
import { isWorkProposalId } from "./proposals";
import { ProposalDetailPage } from "./ProposalDetailPage";
import { asText, isTruthy } from "./runs";

export function PlanDetailPage({ id }: { id: string }) {
  const trimmed = id.trim();
  if (isWorkProposalId(trimmed)) {
    return <ProposalDetailPage id={trimmed} />;
  }
  return <LegacyPlanDetailPage id={trimmed} />;
}

function LegacyPlanDetailPage({ id }: { id: string }) {
  const trimmed = id.trim();
  const validId = trimmed.length > 0;

  const detail = useQuery({
    ...planDetailQuery(trimmed),
    enabled: validId,
  });

  if (!validId) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/plans">← Plans</Link>
        </p>
        <h1 className="text-2xl font-semibold">Plan unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          Invalid plan id.
        </p>
      </>
    );
  }

  const data = detail.data;
  const plan = data?.plan;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/plans" className="text-sm">
          ← Plans
        </Link>
        <div className="flex items-center gap-3">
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

      {detail.isError && <PlanError error={detail.error} />}

      {detail.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading plan <span className="font-mono">{trimmed}</span>…
        </p>
      ) : !detail.isError && !plan ? (
        <>
          <h1 className="text-2xl font-semibold">Plan not found</h1>
          <p role="alert" className="my-3 text-sm text-danger">
            <span className="chip mr-2">404</span>
            Plan {JSON.stringify(trimmed)} was not found.
          </p>
        </>
      ) : data && plan ? (
        <PlanDetailBody data={data} />
      ) : null}
    </>
  );
}

function PlanError({ error }: { error: Error }) {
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
        <h1 className="text-2xl font-semibold">Plan not found</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          <span className="chip mr-2">404</span>
          {error.message}
        </p>
      </>
    );
  }
  return (
    <>
      <h1 className="text-2xl font-semibold">Plan unavailable</h1>
      <Problem error={error} />
    </>
  );
}

function PlanDetailBody({ data }: { data: PlanGetResponse }) {
  const plan = data.plan!;
  const title = asText(plan.title) || asText(plan.id);
  const status = asText(plan.status);
  const scope = asText(plan.scope);
  const author = asText(plan.author);
  const updatedAt = asText(plan.updated_at);
  const needsHuman = isTruthy(data.needs_human) || isTruthy(plan.needs_human);
  const goal = asText(plan.goal);
  const description = asText(plan.description);
  const nextStep = asText(data.next_step_idx);
  const checkpoints = Array.isArray(data.checkpoints) ? data.checkpoints.length : 0;
  const steps = data.steps ?? [];

  return (
    <>
      <h1 className="text-2xl font-semibold">{title}</h1>
      <p className="mt-2 flex flex-wrap items-center gap-1.5 text-sm">
        <span className="chip">{status}</span>
        <span className="chip">scope {scope}</span>
        {needsHuman && <span className="chip chip-bad">needs human</span>}
        <span className="text-muted">
          · updated <time dateTime={updatedAt || undefined}>{updatedAt}</time>
          {author ? ` · by ${author}` : ""} · {checkpoints} checkpoint(s)
        </span>
      </p>

      {goal && goal !== title && (
        <p className="mt-3 text-sm">
          <strong>Goal:</strong> {goal}
        </p>
      )}

      {description && (
        <pre className="mt-3 overflow-x-auto rounded-lg border border-line bg-surface p-3 font-mono text-xs whitespace-pre-wrap">
          {description}
        </pre>
      )}

      <section
        aria-labelledby="steps-h"
        className="mt-4 rounded-lg border border-line bg-surface p-4"
      >
        <h2 id="steps-h" className="mb-2 text-lg font-semibold">
          Steps
        </h2>
        {nextStep && (
          <p className="mb-3 text-sm text-muted">Next actionable step: {nextStep}</p>
        )}
        <div className="overflow-x-auto rounded-md border border-line">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-line text-muted">
                <th scope="col" className="px-3 py-2 font-medium">#</th>
                <th scope="col" className="px-3 py-2 font-medium">Step</th>
                <th scope="col" className="px-3 py-2 font-medium">Status</th>
                <th scope="col" className="px-3 py-2 font-medium">Owner</th>
                <th scope="col" className="px-3 py-2 font-medium">Depends on</th>
                <th scope="col" className="px-3 py-2 font-medium">Retries</th>
              </tr>
            </thead>
            <tbody>
              {steps.map((s, idx) => {
                const stepIdx = asInt(s.step_idx);
                const note = asText(s.note);
                const dependsOn = Array.isArray(s.depends_on)
                  ? s.depends_on.map((d) => String(d)).join(", ")
                  : asText(s.depends_on);
                return (
                  <tr
                    key={`${stepIdx}-${idx}`}
                    className="border-b border-line last:border-b-0 hover:bg-hover"
                  >
                    <td className="px-3 py-2">{stepIdx}</td>
                    <td className="px-3 py-2">
                      {asText(s.description)}
                      {note && <div className="text-xs text-muted">{note}</div>}
                    </td>
                    <td className="px-3 py-2">
                      <span className="chip">{asText(s.status)}</span>
                    </td>
                    <td className="px-3 py-2">{asText(s.owner)}</td>
                    <td className="px-3 py-2">{dependsOn}</td>
                    <td className="px-3 py-2">{asInt(s.retries)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
