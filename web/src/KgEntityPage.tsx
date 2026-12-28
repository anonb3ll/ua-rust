import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import { ApiError } from "./api";
import {
  KG_ENTITY_UNTRUSTED_BANNER,
  kgEntityQuery,
  type KgEntitySearch,
  kgNodeKeys,
  parseKgEntitySearch,
  safeSegment,
} from "./kg";
import { KgEntityLink, KgSubnav, KgTargetLink } from "./KgSvg";
import { Problem } from "./Problem";

export function KgEntityPage({
  id,
  search,
  onSearch,
}: {
  id: string;
  search: KgEntitySearch;
  onSearch: (next: KgEntitySearch) => void;
}) {
  const queryClient = useQueryClient();
  const trimmed = id.trim();
  const validId = safeSegment(trimmed);

  const [predicate, setPredicate] = useState(search.predicate ?? "");
  const [asOf, setAsOf] = useState(search.as_of ?? "");
  const [includeProposed, setIncludeProposed] = useState(Boolean(search.include_proposed));

  useEffect(() => {
    setPredicate(search.predicate ?? "");
    setAsOf(search.as_of ?? "");
    setIncludeProposed(Boolean(search.include_proposed));
  }, [search.predicate, search.as_of, search.include_proposed]);

  const entityQuery = useQuery({
    ...kgEntityQuery(trimmed, search),
    enabled: validId,
  });

  function handleFilterSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(
      parseKgEntitySearch({
        predicate,
        as_of: asOf,
        include_proposed: includeProposed ? "1" : undefined,
      }),
    );
  }

  function handleClearFilters() {
    setPredicate("");
    setAsOf("");
    setIncludeProposed(false);
    onSearch({});
  }

  if (!validId) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/kg">← Knowledge</Link>
        </p>
        <h1 className="text-2xl font-semibold">Entity unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          Invalid entity id.
        </p>
      </>
    );
  }

  const hasFilter = Boolean(search.predicate || search.as_of || search.include_proposed);
  const canonicalId = entityQuery.data?.id || trimmed;

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <Link to="/kg" className="text-sm">
          ← Knowledge
        </Link>
        <div className="flex items-center gap-3">
          <a href={`/ui/kg/entities/${encodeURIComponent(canonicalId)}`} className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={entityQuery.isFetching}
            onClick={() => {
              queryClient.removeQueries({ queryKey: kgNodeKeys.all });
              void entityQuery.refetch();
            }}
          >
            {entityQuery.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <KgSubnav entityId={canonicalId} />

      {entityQuery.isError && <EntityError error={entityQuery.error} />}

      {entityQuery.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading entity <span className="font-mono">{trimmed}</span>…
        </p>
      ) : !entityQuery.isError && entityQuery.data ? (
        <div className="grid gap-5">
          <div>
            <h1 className="flex flex-wrap items-center gap-2 text-2xl font-semibold">
              <span>{entityQuery.data.label}</span>
              {entityQuery.data.class && <span className="chip">{entityQuery.data.class}</span>}
              {entityQuery.data.visibility && (
                <span className="chip">{entityQuery.data.visibility}</span>
              )}
            </h1>
            <p className="mt-2 text-sm text-muted">{KG_ENTITY_UNTRUSTED_BANNER}</p>
          </div>

          {entityQuery.data.resolved_from && (
            <p
              role="status"
              className="rounded-md border border-accent/50 bg-accent-surface px-3 py-2 text-sm"
            >
              Merged entity <code>{entityQuery.data.resolved_from}</code> resolved to canonical
              survivor <code>{entityQuery.data.id}</code>.
            </p>
          )}

          <section
            aria-labelledby="meta-h"
            className="rounded-lg border border-line bg-surface p-4"
          >
            <h2 id="meta-h" className="mb-3 text-lg font-semibold">
              Identity
            </h2>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm [&_dt]:text-muted">
              <dt>Node id</dt>
              <dd className="font-mono text-xs">{entityQuery.data.id}</dd>
              <dt>External id</dt>
              <dd className="font-mono text-xs">{entityQuery.data.external_id}</dd>
              <dt>Class ancestry</dt>
              <dd>
                {entityQuery.data.class_ancestry.map((c, idx) => (
                  <span key={`${c}-${idx}`}>
                    {idx > 0 ? " → " : ""}
                    <code>{c}</code>
                  </span>
                ))}
              </dd>
              <dt>Aliases</dt>
              <dd>
                {entityQuery.data.aliases.length === 0 ? (
                  <span className="text-muted">None</span>
                ) : (
                  <span className="flex flex-wrap gap-1.5">
                    {entityQuery.data.aliases.map((a, idx) => (
                      <span key={`${a}-${idx}`} className="chip">
                        {a}
                      </span>
                    ))}
                  </span>
                )}
              </dd>
              <dt>Keys</dt>
              <dd>
                {entityQuery.data.keys.length === 0 ? (
                  <span className="text-muted">None</span>
                ) : (
                  <span className="flex flex-wrap gap-1.5">
                    {entityQuery.data.keys.map((k, idx) => (
                      <code key={`${k}-${idx}`} className="chip">
                        {k}
                      </code>
                    ))}
                  </span>
                )}
              </dd>
              <dt>Visibility</dt>
              <dd>
                {entityQuery.data.visibility}
                {entityQuery.data.team_id ? ` (team ${entityQuery.data.team_id})` : ""}
              </dd>
              <dt>Asserted by</dt>
              <dd>
                {entityQuery.data.asserted_by}{" "}
                {entityQuery.data.asserted_by_kind && (
                  <span className="chip">{entityQuery.data.asserted_by_kind}</span>
                )}
              </dd>
              <dt>Created</dt>
              <dd>
                <time dateTime={entityQuery.data.created_at || undefined}>
                  {entityQuery.data.created_at}
                </time>
              </dd>
            </dl>
          </section>

          <form
            aria-label="Filter entity facts"
            onSubmit={handleFilterSubmit}
            className="flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
          >
            <label className="grid gap-1 text-xs text-muted">
              Predicates
              <input
                type="text"
                name="predicate"
                className="field w-52"
                value={predicate}
                placeholder="depends_on_service,owns"
                onChange={(e) => setPredicate(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              As of
              <input
                type="text"
                name="as_of"
                className="field w-48"
                value={asOf}
                placeholder="RFC 3339"
                onChange={(e) => setAsOf(e.target.value)}
              />
            </label>
            <label className="flex min-h-9 items-center gap-2 text-xs text-muted">
              <input
                type="checkbox"
                name="include_proposed"
                checked={includeProposed}
                onChange={(e) => setIncludeProposed(e.target.checked)}
              />
              Include proposed
            </label>
            <button type="submit" className="btn btn-primary">
              Filter
            </button>
            {hasFilter && (
              <button type="button" className="btn" onClick={handleClearFilters}>
                Clear
              </button>
            )}
          </form>

          <section
            aria-labelledby="facts-h"
            className="rounded-lg border border-line bg-surface p-4"
          >
            <h2 id="facts-h" className="mb-2 text-lg font-semibold">
              Facts by predicate
            </h2>
            {entityQuery.data.timeline.ok && entityQuery.data.timeline.data.truncated && (
              <p className="mb-3 text-xs text-muted">
                Showing the first 200 facts; narrow by predicate or timestamp to inspect older
                history.
              </p>
            )}
            {!entityQuery.data.timeline.ok ? (
              <p role="alert" className="text-sm text-danger">
                {entityQuery.data.timeline.error.message}
              </p>
            ) : entityQuery.data.timeline.data.predicate_groups.length === 0 ? (
              <p className="text-sm text-muted">No visible facts recorded for this entity.</p>
            ) : (
              <div className="grid gap-4">
                {entityQuery.data.timeline.data.predicate_groups.map((g) => (
                  <div key={g.predicate}>
                    <h3 className="mb-2 text-sm font-semibold">
                      <code>{g.predicate}</code> <span className="chip">{g.facts.length}</span>
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Direction</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Value / Target</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">State</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">World time</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Confidence</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Evidence</th>
                          </tr>
                        </thead>
                        <tbody>
                          {g.facts.map((f, idx) => (
                            <tr
                              key={`${g.predicate}-${idx}`}
                              className="border-b border-line last:border-b-0 hover:bg-hover"
                            >
                              <td className="px-2 py-1.5">
                                <code>{f.direction}</code>
                              </td>
                              <td className="px-2 py-1.5">
                                {f.counterparty_id ? (
                                  <KgEntityLink
                                    id={f.counterparty_id}
                                    label={f.counterparty_label || f.counterparty_id}
                                  />
                                ) : (
                                  <code>{f.literal_value}</code>
                                )}
                              </td>
                              <td className="px-2 py-1.5">
                                <span
                                  className={`chip ${f.state === "proposed" ? "chip-warn" : "chip-ok"}`}
                                >
                                  {f.state}
                                </span>
                              </td>
                              <td className="px-2 py-1.5 font-mono text-xs">{f.world_span}</td>
                              <td className="px-2 py-1.5">{f.confidence}</td>
                              <td className="px-2 py-1.5 text-xs">
                                {f.sources.length === 0 ? (
                                  <span className="text-muted">Direct ({f.asserted_by})</span>
                                ) : (
                                  <div className="grid gap-1">
                                    {f.sources.map((s, sIdx) => (
                                      <div key={`${g.predicate}-${idx}-src-${sIdx}`}>
                                        <KgTargetLink target={s.target}>{s.label}</KgTargetLink>{" "}
                                        <span className="text-muted">
                                          ({s.extractor}, conf {s.confidence})
                                        </span>
                                        {s.span && (
                                          <details className="mt-1">
                                            <summary className="cursor-pointer text-muted">
                                              Span
                                            </summary>
                                            <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded border border-line bg-raised p-2 font-mono text-xs">
                                              {s.span}
                                            </pre>
                                          </details>
                                        )}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section
            aria-labelledby="timeline-h"
            className="rounded-lg border border-line bg-surface p-4"
          >
            <h2 id="timeline-h" className="mb-3 text-lg font-semibold">
              Timeline
            </h2>
            {!entityQuery.data.timeline.ok ? (
              <p role="alert" className="text-sm text-danger">
                {entityQuery.data.timeline.error.message}
              </p>
            ) : entityQuery.data.timeline.data.timeline.length === 0 ? (
              <p className="text-sm text-muted">No timeline entries.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-2 py-1.5 font-medium">World time</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Record time</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Predicate</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Target / Value</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">State</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Asserted by</th>
                    </tr>
                  </thead>
                  <tbody>
                    {entityQuery.data.timeline.data.timeline.map((r, idx) => (
                      <tr
                        key={`tl-${idx}`}
                        className="border-b border-line last:border-b-0 hover:bg-hover"
                      >
                        <td className="px-2 py-1.5 font-mono text-xs">{r.world_span}</td>
                        <td className="px-2 py-1.5 font-mono text-xs">{r.valid_span}</td>
                        <td className="px-2 py-1.5">
                          <code>{r.predicate}</code>{" "}
                          <span className="text-xs text-muted">({r.direction})</span>
                        </td>
                        <td className="px-2 py-1.5">
                          {r.counterparty_id ? (
                            <KgEntityLink
                              id={r.counterparty_id}
                              label={r.counterparty_label || r.counterparty_id}
                            />
                          ) : (
                            <code>{r.literal_value}</code>
                          )}
                        </td>
                        <td className="px-2 py-1.5">
                          <span
                            className={`chip ${r.state === "proposed" ? "chip-warn" : "chip-ok"}`}
                          >
                            {r.state}
                          </span>
                        </td>
                        <td className="px-2 py-1.5">{r.asserted_by}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section
            aria-labelledby="neighbors-h"
            className="rounded-lg border border-line bg-surface p-4"
          >
            <h2 id="neighbors-h" className="mb-3 text-lg font-semibold">
              Neighbours
            </h2>
            {entityQuery.data.neighbors.ok && entityQuery.data.neighbors.data.truncated && (
              <p className="mb-3 text-xs text-muted">
                Showing first 50 neighbours. Use the{" "}
                <Link to="/kg/graph" search={{ mode: "khop", seed: canonicalId }}>
                  bounded graph view
                </Link>{" "}
                to explore further.
              </p>
            )}
            {!entityQuery.data.neighbors.ok ? (
              <p role="alert" className="text-sm text-danger">
                {entityQuery.data.neighbors.error.message}
              </p>
            ) : entityQuery.data.neighbors.data.neighbors.length === 0 ? (
              <p className="text-sm text-muted">No visible neighbours.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-2 py-1.5 font-medium">Direction</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Edge</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Neighbour</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Kind</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Visibility</th>
                      <th scope="col" className="px-2 py-1.5 font-medium">Weight</th>
                    </tr>
                  </thead>
                  <tbody>
                    {entityQuery.data.neighbors.data.neighbors.map((n, idx) => (
                      <tr
                        key={`nb-${idx}`}
                        className="border-b border-line last:border-b-0 hover:bg-hover"
                      >
                        <td className="px-2 py-1.5">
                          <code>{n.direction}</code>
                        </td>
                        <td className="px-2 py-1.5">
                          <code>{n.edge_kind}</code> <span className="chip">{n.edge_state}</span>
                        </td>
                        <td className="px-2 py-1.5">
                          <KgTargetLink target={n.target}>{n.node_label}</KgTargetLink>
                        </td>
                        <td className="px-2 py-1.5">
                          <span className="chip">{n.node_kind}</span>
                        </td>
                        <td className="px-2 py-1.5">
                          <span className="chip">{n.visibility}</span>
                        </td>
                        <td className="px-2 py-1.5">{n.weight}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : null}
    </>
  );
}

function EntityError({ error }: { error: Error }) {
  if (error instanceof ApiError && (error.status === 403 || error.status === 404)) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Entity unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          <span className={`chip mr-2 ${error.status === 403 ? "chip-bad" : ""}`}>
            {error.status}
          </span>
          {error.message}
        </p>
      </>
    );
  }
  return (
    <>
      <h1 className="text-2xl font-semibold">Entity unavailable</h1>
      <Problem error={error} />
    </>
  );
}
