import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import {
  asInt,
  DELEGATION_STATUSES,
  delegationSummary,
  type DelegationStatus,
  effectiveDelegationStatus,
  effectivePlanStatus,
  parsePlansSearch,
  PLAN_STATUSES,
  type PlanStatus,
  type PlansSearch,
  plansPanelsQuery,
} from "./coord";
import { asText, isTruthy, parseTaskId } from "./runs";

export function PlansPage({
  search,
  onSearch,
}: {
  search: PlansSearch;
  onSearch: (next: PlansSearch) => void;
}) {
  const activeStatus = effectivePlanStatus(search);
  const activeDelegations = effectiveDelegationStatus(search);
  const [status, setStatus] = useState<PlanStatus>(activeStatus);
  const [delegations, setDelegations] = useState<DelegationStatus>(activeDelegations);

  useEffect(() => {
    setStatus(activeStatus);
    setDelegations(activeDelegations);
  }, [activeStatus, activeDelegations]);

  const panels = useQuery(plansPanelsQuery(activeStatus, activeDelegations));

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parsePlansSearch({ status, delegations }));
  }

  const plansPanel = panels.data?.plans;
  const delegationsPanel = panels.data?.delegations;
  const planRows = plansPanel?.ok ? (plansPanel.data.plans ?? []) : [];
  const delegationRows = delegationsPanel?.ok ? (delegationsPanel.data.delegations ?? []) : [];

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Plans and delegations</h1>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/plans" className="text-sm">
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

      <form
        aria-label="Filter plans and delegations"
        onSubmit={handleSubmit}
        className="mb-5 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Plan status
          <select
            name="status"
            className="field w-40"
            value={status}
            onChange={(e) => setStatus(e.target.value as PlanStatus)}
          >
            {PLAN_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Delegation status
          <select
            name="delegations"
            className="field w-40"
            value={delegations}
            onChange={(e) => setDelegations(e.target.value as DelegationStatus)}
          >
            {DELEGATION_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" className="btn btn-primary">
          Apply
        </button>
      </form>

      {panels.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading plans and delegations…
        </p>
      ) : (
        <div className="grid gap-6">
          <section aria-labelledby="plans-h">
            <h2 id="plans-h" className="mb-2 text-lg font-semibold">
              Plans
            </h2>
            {plansPanel && !plansPanel.ok ? (
              <p role="alert" className="my-3 text-sm text-danger">
                {plansPanel.error.message}{" "}
                <button type="button" className="btn ml-2" onClick={() => void panels.refetch()}>
                  Try again
                </button>
              </p>
            ) : planRows.length === 0 ? (
              <p className="my-3 text-sm text-muted">No plans with status {activeStatus}.</p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-3 py-2 font-medium">Plan</th>
                      <th scope="col" className="px-3 py-2 font-medium">Status</th>
                      <th scope="col" className="px-3 py-2 font-medium">Scope</th>
                      <th scope="col" className="px-3 py-2 font-medium">Author</th>
                      <th scope="col" className="px-3 py-2 font-medium">Updated</th>
                    </tr>
                  </thead>
                  <tbody>
                    {planRows.map((p) => {
                      const title = asText(p.title) || asText(p.id);
                      const updatedAt = asText(p.updated_at);
                      return (
                        <tr
                          key={p.id}
                          className="border-b border-line last:border-b-0 hover:bg-hover"
                        >
                          <td className="px-3 py-2">
                            <Link to="/plans/$id" params={{ id: p.id }}>
                              {title}
                            </Link>
                            {isTruthy(p.needs_human) && (
                              <>
                                {" "}
                                <span className="chip chip-bad">needs human</span>
                              </>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <span className="chip">{asText(p.status)}</span>
                          </td>
                          <td className="px-3 py-2">{asText(p.scope)}</td>
                          <td className="px-3 py-2">{asText(p.author)}</td>
                          <td className="px-3 py-2 text-muted">
                            <time dateTime={updatedAt || undefined}>{updatedAt}</time>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section aria-labelledby="delegations-h">
            <h2 id="delegations-h" className="mb-2 text-lg font-semibold">
              Delegations
            </h2>
            {delegationsPanel && !delegationsPanel.ok ? (
              <p role="alert" className="my-3 text-sm text-danger">
                {delegationsPanel.error.message}{" "}
                <button type="button" className="btn ml-2" onClick={() => void panels.refetch()}>
                  Try again
                </button>
              </p>
            ) : delegationRows.length === 0 ? (
              <p className="my-3 text-sm text-muted">
                No delegations with status {activeDelegations}.
              </p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-3 py-2 font-medium">Id</th>
                      <th scope="col" className="px-3 py-2 font-medium">From → to</th>
                      <th scope="col" className="px-3 py-2 font-medium">Status</th>
                      <th scope="col" className="px-3 py-2 font-medium">Task</th>
                      <th scope="col" className="px-3 py-2 font-medium">Summary</th>
                      <th scope="col" className="px-3 py-2 font-medium">Deadline</th>
                    </tr>
                  </thead>
                  <tbody>
                    {delegationRows.map((d) => {
                      const idNum = asInt(d.id);
                      const idStr = String(d.id);
                      const taskId = parseTaskId(d.task_id);
                      return (
                        <tr
                          key={idStr}
                          className="border-b border-line last:border-b-0 hover:bg-hover"
                        >
                          <td className="px-3 py-2">
                            <Link to="/delegations/$id" params={{ id: idStr }}>
                              #{idNum}
                            </Link>
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            {asText(d.from_agent)} → {asText(d.to_agent)}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <span className="chip">{asText(d.status)}</span>
                            {isTruthy(d.overdue) && (
                              <>
                                {" "}
                                <span className="chip chip-bad">overdue</span>
                              </>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            {taskId !== null && (
                              <Link to="/work" search={{ task: taskId }}>
                                #{taskId}
                              </Link>
                            )}
                          </td>
                          <td className="px-3 py-2">{delegationSummary(d.task_spec)}</td>
                          <td className="px-3 py-2 text-muted">{asText(d.deadline)}</td>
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
