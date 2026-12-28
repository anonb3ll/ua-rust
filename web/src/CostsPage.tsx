import { useQuery } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { asInt } from "./coord";
import {
  COST_GROUP_BYS,
  type CostGroupBy,
  costGroupLabel,
  costRollupQuery,
  costsApiHref,
  type CostsSearch,
  effectiveCostGroupBy,
  formatMicroUsd,
  parseCostsSearch,
} from "./costs";
import { asText } from "./runs";

export function CostsPage({
  search,
  onSearch,
}: {
  search: CostsSearch;
  onSearch: (next: CostsSearch) => void;
}) {
  const activeGroupBy = effectiveCostGroupBy(search);
  const [groupBy, setGroupBy] = useState<CostGroupBy>(activeGroupBy);
  const [since, setSince] = useState(search.since ?? "");
  const [until, setUntil] = useState(search.until ?? "");

  useEffect(() => {
    setGroupBy(activeGroupBy);
    setSince(search.since ?? "");
    setUntil(search.until ?? "");
  }, [activeGroupBy, search.since, search.until]);

  const report = useQuery(costRollupQuery(search));
  const apiHref = costsApiHref(search);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parseCostsSearch({ group_by: groupBy, since, until }));
  }

  const data = report.data;
  const totals = data?.totals ?? {};
  const groups = data?.groups ?? [];
  const totalUnknown = asInt(totals.unknown_cost_runs);
  const totalIncomplete = asInt(totals.incomplete_runs);
  const windowSince = asText(data?.since);
  const windowUntil = asText(data?.until);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Costs</h1>
          <p className="mt-1 text-sm text-muted">
            Read-only spend rollups from the cost ledger (integer micro-USD; unpriced runs stay
            marked incomplete, never $0). <a href={apiHref}>JSON API</a>
          </p>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/costs" className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={report.isFetching}
            onClick={() => void report.refetch()}
          >
            {report.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <form
        aria-label="Filter costs"
        onSubmit={handleSubmit}
        className="mb-4 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Group by
          <select
            name="group_by"
            className="field w-36"
            value={groupBy}
            onChange={(e) => setGroupBy(e.target.value as CostGroupBy)}
          >
            {COST_GROUP_BYS.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Since (RFC 3339)
          <input
            type="text"
            name="since"
            className="field w-52"
            value={since}
            placeholder="current UTC month"
            onChange={(e) => setSince(e.target.value)}
          />
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Until (RFC 3339)
          <input
            type="text"
            name="until"
            className="field w-52"
            value={until}
            placeholder="next UTC month"
            onChange={(e) => setUntil(e.target.value)}
          />
        </label>
        <button type="submit" className="btn btn-primary">
          Apply
        </button>
      </form>

      {report.isError && (
        <p role="alert" className="my-4 text-sm text-danger">
          {report.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void report.refetch()}>
            Try again
          </button>
        </p>
      )}

      {report.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading costs…
        </p>
      ) : !report.isError && data ? (
        <div className="grid gap-4">
          <p className="text-sm text-muted">
            Organization <span className="font-mono text-xs text-fg">{asText(data.org_id)}</span>{" "}
            · scope <span className="chip">{asText(data.scope)}</span> · window{" "}
            <time dateTime={windowSince || undefined}>{windowSince}</time> ..{" "}
            <time dateTime={windowUntil || undefined}>{windowUntil}</time>
          </p>

          <div className="overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-line text-muted">
                  <th scope="col" className="px-3 py-2 font-medium">Priced spend</th>
                  <th scope="col" className="px-3 py-2 font-medium">Runs</th>
                  <th scope="col" className="px-3 py-2 font-medium">Unknown-cost runs</th>
                  <th scope="col" className="px-3 py-2 font-medium">Incomplete runs</th>
                  <th scope="col" className="px-3 py-2 font-medium">Input tokens</th>
                  <th scope="col" className="px-3 py-2 font-medium">Output tokens</th>
                  <th scope="col" className="px-3 py-2 font-medium">Cache read</th>
                  <th scope="col" className="px-3 py-2 font-medium">Cache write</th>
                  <th scope="col" className="px-3 py-2 font-medium">Reasoning</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td className="px-3 py-2 font-mono text-xs">
                    <strong>{formatMicroUsd(totals.priced_microusd)}</strong>
                  </td>
                  <td className="px-3 py-2">{asInt(totals.runs)}</td>
                  <td className="px-3 py-2">
                    {totalUnknown > 0 ? (
                      <span className="chip chip-bad">{totalUnknown}</span>
                    ) : (
                      "0"
                    )}
                  </td>
                  <td className="px-3 py-2">
                    {totalIncomplete > 0 ? (
                      <span className="chip chip-bad">{totalIncomplete}</span>
                    ) : (
                      "0"
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{asInt(totals.input_tokens)}</td>
                  <td className="px-3 py-2 font-mono text-xs">{asInt(totals.output_tokens)}</td>
                  <td className="px-3 py-2 font-mono text-xs">{asInt(totals.cache_read_tokens)}</td>
                  <td className="px-3 py-2 font-mono text-xs">{asInt(totals.cache_write_tokens)}</td>
                  <td className="px-3 py-2 font-mono text-xs">{asInt(totals.reasoning_tokens)}</td>
                </tr>
              </tbody>
            </table>
          </div>

          {groups.length === 0 ? (
            <p className="text-sm text-muted">No cost events in this window.</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-line bg-surface">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-muted">
                    <th scope="col" className="px-3 py-2 font-medium">{activeGroupBy}</th>
                    <th scope="col" className="px-3 py-2 font-medium">Priced spend</th>
                    <th scope="col" className="px-3 py-2 font-medium">Events</th>
                    <th scope="col" className="px-3 py-2 font-medium">Runs</th>
                    <th scope="col" className="px-3 py-2 font-medium">Unknown-cost</th>
                    <th scope="col" className="px-3 py-2 font-medium">Complete</th>
                    <th scope="col" className="px-3 py-2 font-medium">Input</th>
                    <th scope="col" className="px-3 py-2 font-medium">Output</th>
                    <th scope="col" className="px-3 py-2 font-medium">Cache read</th>
                    <th scope="col" className="px-3 py-2 font-medium">Cache write</th>
                    <th scope="col" className="px-3 py-2 font-medium">Reasoning</th>
                  </tr>
                </thead>
                <tbody>
                  {groups.map((g, idx) => {
                    const label = costGroupLabel(g);
                    const costComplete =
                      typeof g.cost_complete === "boolean" ? g.cost_complete : true;
                    return (
                      <tr
                        key={`${label}-${idx}`}
                        className="border-b border-line last:border-b-0 hover:bg-hover"
                      >
                        <td className="px-3 py-2 font-mono text-xs">{label}</td>
                        <td className="px-3 py-2 font-mono text-xs">
                          {formatMicroUsd(g.priced_microusd)}
                        </td>
                        <td className="px-3 py-2">{asInt(g.events)}</td>
                        <td className="px-3 py-2">{asInt(g.runs)}</td>
                        <td className="px-3 py-2">{asInt(g.unknown_cost_runs)}</td>
                        <td className="px-3 py-2">
                          {costComplete ? (
                            <span className="chip">complete</span>
                          ) : (
                            <span className="chip chip-bad">incomplete</span>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">{asInt(g.input_tokens)}</td>
                        <td className="px-3 py-2 font-mono text-xs">{asInt(g.output_tokens)}</td>
                        <td className="px-3 py-2 font-mono text-xs">{asInt(g.cache_read_tokens)}</td>
                        <td className="px-3 py-2 font-mono text-xs">{asInt(g.cache_write_tokens)}</td>
                        <td className="px-3 py-2 font-mono text-xs">{asInt(g.reasoning_tokens)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </>
  );
}
