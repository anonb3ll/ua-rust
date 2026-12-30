import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import {
  asInt,
  clipText,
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
import {
  PROPOSAL_STATUSES,
  proposalStatusLabel,
  type ProposalStatusFilter,
  type WorkProposalSummary,
  workProposalListQuery,
} from "./proposals";
import { asText, isTruthy, parseTaskId } from "./runs";
import { timeAgo } from "./time";

function proposalStatusChip(status: string): string {
  if (status === "approved") return "chip chip-ok";
  if (status === "pending" || status === "approving") return "chip chip-warn";
  if (status === "rejected") return "chip chip-bad";
  return "chip";
}

function summarizeItemCounts(counts: Record<string, number> | undefined): string {
  if (!counts) return "—";
  const parts: string[] = [];
  for (const key of ["pending", "approving", "approved", "rejected", "withdrawn"]) {
    const n = counts[key];
    if (typeof n === "number" && n > 0) parts.push(`${n} ${proposalStatusLabel(key)}`);
  }
  return parts.length > 0 ? parts.join(" · ") : "0 items";
}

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
  const [proposalStatus, setProposalStatus] = useState<ProposalStatusFilter>("pending");

  useEffect(() => {
    setStatus(activeStatus);
    setDelegations(activeDelegations);
  }, [activeStatus, activeDelegations]);

  const proposalsQuery = useQuery(workProposalListQuery(proposalStatus));
  const panels = useQuery(plansPanelsQuery(activeStatus, activeDelegations));

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parsePlansSearch({ status, delegations }));
  }

  function handleRefresh() {
    void proposalsQuery.refetch();
    void panels.refetch();
  }

  const proposalRows: WorkProposalSummary[] = proposalsQuery.data?.proposals ?? [];
  const plansPanel = panels.data?.plans;
  const delegationsPanel = panels.data?.delegations;
  const planRows = plansPanel?.ok ? (plansPanel.data.plans ?? []) : [];
  const delegationRows = delegationsPanel?.ok ? (delegationsPanel.data.delegations ?? []) : [];
  const isFetching = proposalsQuery.isFetching || panels.isFetching;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Plans and delegations</h1>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="btn"
            disabled={isFetching}
            onClick={handleRefresh}
          >
            {isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <section aria-labelledby="proposed-plans-h" className="mb-6">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="proposed-plans-h" className="text-lg font-semibold">
              Proposed plans
            </h2>
            <p className="text-xs text-muted">
              Plans filed by agents for your review. Approving creates tasks only and starts nothing.
            </p>
          </div>
          <label className="flex items-center gap-2 text-xs text-muted">
            <span>Proposed status</span>
            <select
              name="proposal_status"
              className="field w-36"
              value={proposalStatus}
              onChange={(e) => setProposalStatus(e.target.value as ProposalStatusFilter)}
            >
              {PROPOSAL_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s === "all" ? "all" : proposalStatusLabel(s)}
                </option>
              ))}
            </select>
          </label>
        </div>

        {proposalsQuery.isPending ? (
          <p role="status" className="my-3 text-sm text-muted">
            Loading proposed plans…
          </p>
        ) : proposalsQuery.isError ? (
          <p role="alert" className="my-3 text-sm text-danger">
            {proposalsQuery.error.message}{" "}
            <button type="button" className="btn ml-2" onClick={() => void proposalsQuery.refetch()}>
              Try again
            </button>
          </p>
        ) : proposalRows.length === 0 ? (
          <p className="my-3 text-sm text-muted">
            No proposed plans{proposalStatus === "all" ? "" : ` with status ${proposalStatus}`}.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-line text-muted">
                  <th scope="col" className="px-3 py-2 font-medium">Plan</th>
                  <th scope="col" className="px-3 py-2 font-medium">Status</th>
                  <th scope="col" className="px-3 py-2 font-medium">Tasks</th>
                  <th scope="col" className="px-3 py-2 font-medium">Proposed by</th>
                  <th scope="col" className="px-3 py-2 font-medium">Created</th>
                </tr>
              </thead>
              <tbody>
                {proposalRows.map((p) => (
                  <tr
                    key={p.id}
                    className="border-b border-line last:border-b-0 hover:bg-hover"
                  >
                    <td className="px-3 py-2">
                      <Link to="/plans/$id" params={{ id: p.id }} className="font-medium">
                        <bdi>{p.title}</bdi>
                      </Link>
                      {p.goal && (
                        <div className="mt-0.5 text-xs text-muted">
                          <bdi>{clipText(p.goal, 140)}</bdi>
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <span className={proposalStatusChip(p.status)}>{proposalStatusLabel(p.status)}</span>
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap text-xs text-muted">
                      {summarizeItemCounts(p.item_counts)}
                    </td>
                    <td className="px-3 py-2">
                      <bdi>{p.proposer}</bdi>
                    </td>
                    <td className="px-3 py-2 text-muted whitespace-nowrap">
                      <time dateTime={p.created_at} title={p.created_at}>
                        {timeAgo(p.created_at) || p.created_at}
                      </time>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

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
