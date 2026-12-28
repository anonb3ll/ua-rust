import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import {
  effectiveGraphMode,
  KG_GRAPH_KHOP_UNTRUSTED_BANNER,
  KG_GRAPH_PATH_UNTRUSTED_BANNER,
  KG_SEARCH_UNTRUSTED_BANNER,
  type KgGraphDirection,
  type KgGraphSearch,
  kgKHopQuery,
  kgNodeKeys,
  kgPathQuery,
  type KgRouteTarget,
  parseKgGraphSearch,
  safeSegment,
  splitCsv,
} from "./kg";
import { KgEntityLink, KgSubnav, KgSvg, KgTargetLink } from "./KgSvg";

export function KgGraphPage({
  search,
  onSearch,
}: {
  search: KgGraphSearch;
  onSearch: (next: KgGraphSearch) => void;
}) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const activeMode = effectiveGraphMode(search);

  const [from, setFrom] = useState(search.from ?? "");
  const [to, setTo] = useState(search.to ?? "");
  const [predicate, setPredicate] = useState(search.predicate ?? "");
  const [pathMaxHops, setPathMaxHops] = useState(
    String(activeMode === "path" ? (search.max_hops ?? 4) : 4),
  );
  const [worldAt, setWorldAt] = useState(search.world_at ?? "");
  const [asOf, setAsOf] = useState(search.as_of ?? "");
  const [pathIncludeProposed, setPathIncludeProposed] = useState(Boolean(search.include_proposed));

  const [seed, setSeed] = useState(search.seed ?? "");
  const [khopMaxHops, setKhopMaxHops] = useState(
    String(activeMode === "khop" ? (search.max_hops ?? 2) : 2),
  );
  const [direction, setDirection] = useState<KgGraphDirection>(search.direction ?? "both");
  const [edgeKind, setEdgeKind] = useState(search.edge_kind ?? "");
  const [nodeKind, setNodeKind] = useState(search.node_kind ?? "");
  const [maxNodes, setMaxNodes] = useState(String(search.max_nodes ?? 50));
  const [maxEdges, setMaxEdges] = useState(String(search.max_edges ?? 120));
  const [khopIncludeProposed, setKhopIncludeProposed] = useState(Boolean(search.include_proposed));

  useEffect(() => {
    const mode = effectiveGraphMode(search);
    setFrom(search.from ?? "");
    setTo(search.to ?? "");
    setPredicate(search.predicate ?? "");
    setPathMaxHops(String(mode === "path" ? (search.max_hops ?? 4) : 4));
    setWorldAt(search.world_at ?? "");
    setAsOf(search.as_of ?? "");
    setPathIncludeProposed(Boolean(search.include_proposed));
    setSeed(search.seed ?? "");
    setKhopMaxHops(String(mode === "khop" ? (search.max_hops ?? 2) : 2));
    setDirection(search.direction ?? "both");
    setEdgeKind(search.edge_kind ?? "");
    setNodeKind(search.node_kind ?? "");
    setMaxNodes(String(search.max_nodes ?? 50));
    setMaxEdges(String(search.max_edges ?? 120));
    setKhopIncludeProposed(Boolean(search.include_proposed));
  }, [
    search.mode,
    search.from,
    search.to,
    search.seed,
    search.predicate,
    search.direction,
    search.edge_kind,
    search.node_kind,
    search.max_hops,
    search.max_nodes,
    search.max_edges,
    search.world_at,
    search.as_of,
    search.include_proposed,
  ]);

  const pathEnabled = activeMode === "path" && Boolean(search.from && search.to);
  const khopEnabled = activeMode === "khop" && Boolean(splitCsv(search.seed)?.length);

  const pathQuery = useQuery({
    ...kgPathQuery(search),
    enabled: pathEnabled,
  });

  const khopQuery = useQuery({
    ...kgKHopQuery(search),
    enabled: khopEnabled,
  });

  const isFetching = pathEnabled
    ? pathQuery.isFetching
    : khopEnabled
      ? khopQuery.isFetching
      : false;

  function handleRefresh() {
    queryClient.removeQueries({ queryKey: kgNodeKeys.all });
    if (pathEnabled) void pathQuery.refetch();
    else if (khopEnabled) void khopQuery.refetch();
  }

  function handlePathSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(
      parseKgGraphSearch({
        mode: "path",
        from,
        to,
        predicate,
        max_hops: pathMaxHops,
        world_at: worldAt,
        as_of: asOf,
        include_proposed: pathIncludeProposed ? "1" : undefined,
      }),
    );
  }

  function handleKHopSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(
      parseKgGraphSearch({
        mode: "khop",
        seed,
        max_hops: khopMaxHops,
        direction,
        edge_kind: edgeKind,
        node_kind: nodeKind,
        max_nodes: maxNodes,
        max_edges: maxEdges,
        include_proposed: khopIncludeProposed ? "1" : undefined,
      }),
    );
  }

  function handleSvgNavigate(target: KgRouteTarget) {
    switch (target.kind) {
      case "entity":
        if (safeSegment(target.id)) {
          void navigate({ to: "/kg/entities/$id", params: { id: target.id } });
        }
        break;
      case "task":
        void navigate({ to: "/work", search: { task: target.taskId } });
        break;
      case "memory":
        if (safeSegment(target.id)) {
          void navigate({ to: "/memory/$id", params: { id: target.id } });
        }
        break;
      case "plan":
        if (safeSegment(target.id)) {
          void navigate({ to: "/plans/$id", params: { id: target.id } });
        }
        break;
      case "run":
        if (safeSegment(target.id)) {
          void navigate({ to: "/runs/$id", params: { id: target.id } });
        }
        break;
      case "graph_khop":
        if (safeSegment(target.seed)) {
          onSearch({ mode: "khop", seed: target.seed });
        }
        break;
      case "graph_path":
        if (safeSegment(target.from)) {
          onSearch({ mode: "path", from: target.from });
        }
        break;
      case "none":
        break;
    }
  }

  return (
    <>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Knowledge Graph View</h1>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/kg/graph" className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={isFetching || (!pathEnabled && !khopEnabled)}
            onClick={handleRefresh}
          >
            {isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <KgSubnav current="graph" />

      <div className="mb-5 grid gap-4 lg:grid-cols-2">
        <section
          aria-labelledby="path-form-h"
          className="rounded-lg border border-line bg-surface p-4"
        >
          <h2 id="path-form-h" className="mb-3 text-lg font-semibold">
            Shortest path (<code>kg_path</code>)
          </h2>
          <form onSubmit={handlePathSubmit} className="flex flex-wrap items-end gap-3">
            <label className="grid gap-1 text-xs text-muted">
              From entity
              <input
                type="text"
                name="from"
                className="field w-52"
                value={from}
                placeholder="node id or Class:ULID"
                onChange={(e) => setFrom(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              To entity
              <input
                type="text"
                name="to"
                className="field w-52"
                value={to}
                placeholder="node id or Class:ULID"
                onChange={(e) => setTo(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Predicates
              <input
                type="text"
                name="predicate"
                className="field w-48"
                value={predicate}
                placeholder="depends_on_service,owns"
                onChange={(e) => setPredicate(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Max hops
              <input
                type="number"
                name="max_hops"
                min={1}
                max={6}
                className="field w-24"
                value={pathMaxHops}
                onChange={(e) => setPathMaxHops(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              World at
              <input
                type="text"
                name="world_at"
                className="field w-44"
                value={worldAt}
                placeholder="RFC 3339"
                onChange={(e) => setWorldAt(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              As of
              <input
                type="text"
                name="as_of"
                className="field w-44"
                value={asOf}
                placeholder="RFC 3339"
                onChange={(e) => setAsOf(e.target.value)}
              />
            </label>
            <label className="flex min-h-9 items-center gap-2 text-xs text-muted">
              <input
                type="checkbox"
                name="include_proposed"
                checked={pathIncludeProposed}
                onChange={(e) => setPathIncludeProposed(e.target.checked)}
              />
              Include proposed
            </label>
            <button type="submit" className="btn btn-primary">
              Find path
            </button>
          </form>
        </section>

        <section
          aria-labelledby="khop-form-h"
          className="rounded-lg border border-line bg-surface p-4"
        >
          <h2 id="khop-form-h" className="mb-3 text-lg font-semibold">
            Bounded neighbourhood (<code>k_hop</code>)
          </h2>
          <form onSubmit={handleKHopSubmit} className="flex flex-wrap items-end gap-3">
            <label className="grid gap-1 text-xs text-muted">
              Seed node ids
              <input
                type="text"
                name="seed"
                className="field w-60"
                value={seed}
                placeholder="node ULID(s), comma-separated"
                onChange={(e) => setSeed(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Hops
              <input
                type="number"
                name="max_hops"
                min={1}
                max={4}
                className="field w-20"
                value={khopMaxHops}
                onChange={(e) => setKhopMaxHops(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Direction
              <select
                name="direction"
                className="field"
                value={direction}
                onChange={(e) =>
                  setDirection(
                    e.target.value === "out"
                      ? "out"
                      : e.target.value === "in"
                        ? "in"
                        : "both",
                  )
                }
              >
                <option value="both">both</option>
                <option value="out">out</option>
                <option value="in">in</option>
              </select>
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Edge kinds
              <input
                type="text"
                name="edge_kind"
                className="field w-44"
                value={edgeKind}
                placeholder="fact,derived_from"
                onChange={(e) => setEdgeKind(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Node kinds
              <input
                type="text"
                name="node_kind"
                className="field w-44"
                value={nodeKind}
                placeholder="entity,episode"
                onChange={(e) => setNodeKind(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Max nodes
              <input
                type="number"
                name="max_nodes"
                min={1}
                max={200}
                className="field w-24"
                value={maxNodes}
                onChange={(e) => setMaxNodes(e.target.value)}
              />
            </label>
            <label className="grid gap-1 text-xs text-muted">
              Max edges
              <input
                type="number"
                name="max_edges"
                min={1}
                max={500}
                className="field w-24"
                value={maxEdges}
                onChange={(e) => setMaxEdges(e.target.value)}
              />
            </label>
            <label className="flex min-h-9 items-center gap-2 text-xs text-muted">
              <input
                type="checkbox"
                name="include_proposed"
                checked={khopIncludeProposed}
                onChange={(e) => setKhopIncludeProposed(e.target.checked)}
              />
              Include proposed
            </label>
            <button type="submit" className="btn btn-primary">
              Explore k-hop
            </button>
          </form>
        </section>
      </div>

      {pathEnabled && (
        <>
          <p className="mb-3 text-sm text-muted">{KG_GRAPH_PATH_UNTRUSTED_BANNER}</p>
          {pathQuery.isError && (
            <p role="alert" className="my-4 text-sm text-danger">
              {pathQuery.error.message}{" "}
              <button type="button" className="btn ml-2" onClick={() => void pathQuery.refetch()}>
                Try again
              </button>
            </p>
          )}
          {pathQuery.isPending ? (
            <p role="status" className="text-sm text-muted">
              Tracing shortest path…
            </p>
          ) : !pathQuery.isError && pathQuery.data ? (
            <section
              aria-labelledby="path-res-h"
              className="rounded-lg border border-line bg-surface p-4"
            >
              <h2 id="path-res-h" className="mb-3 flex flex-wrap items-center gap-2 text-lg font-semibold">
                <span>
                  Path:{" "}
                  <KgEntityLink id={pathQuery.data.from_id} label={pathQuery.data.from_label} /> →{" "}
                  <KgEntityLink id={pathQuery.data.to_id} label={pathQuery.data.to_label} />
                </span>
                {pathQuery.data.found ? (
                  <span className="chip chip-ok">{pathQuery.data.hops} hops</span>
                ) : (
                  <span className="chip chip-warn">no path</span>
                )}
                {pathQuery.data.truncated && <span className="chip chip-warn">truncated</span>}
              </h2>

              {pathQuery.data.svg && (
                <KgSvg
                  diagram={pathQuery.data.svg}
                  ariaLabel="Bounded path graph"
                  onNavigate={handleSvgNavigate}
                />
              )}

              {pathQuery.data.path.length === 0 ? (
                <p className="mt-2 text-sm text-muted">
                  {pathQuery.data.found
                    ? "Start and target are the same entity (0 hops)."
                    : "No visible path within the hop bound."}
                </p>
              ) : (
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-line text-muted">
                        <th scope="col" className="px-2 py-1.5 font-medium">Hop</th>
                        <th scope="col" className="px-2 py-1.5 font-medium">Subject</th>
                        <th scope="col" className="px-2 py-1.5 font-medium">Predicate</th>
                        <th scope="col" className="px-2 py-1.5 font-medium">Object</th>
                        <th scope="col" className="px-2 py-1.5 font-medium">World time</th>
                        <th scope="col" className="px-2 py-1.5 font-medium">Confidence</th>
                        <th scope="col" className="px-2 py-1.5 font-medium">Evidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pathQuery.data.path.map((h, idx) => (
                        <tr
                          key={`hop-${idx}`}
                          className="border-b border-line last:border-b-0 hover:bg-hover"
                        >
                          <td className="px-2 py-1.5">
                            {idx + 1} <span className="text-xs text-muted">({h.direction})</span>
                          </td>
                          <td className="px-2 py-1.5">
                            <KgEntityLink
                              id={h.subject_id}
                              label={h.subject_label || h.subject_id}
                            />
                          </td>
                          <td className="px-2 py-1.5">
                            <code>{h.predicate}</code> <span className="chip">{h.state}</span>
                          </td>
                          <td className="px-2 py-1.5">
                            <KgEntityLink id={h.object_id} label={h.object_label || h.object_id} />
                          </td>
                          <td className="px-2 py-1.5 font-mono text-xs">{h.world_span}</td>
                          <td className="px-2 py-1.5">{h.confidence}</td>
                          <td className="px-2 py-1.5 text-xs">
                            {h.evidence.length === 0 ? (
                              <span className="text-muted">Direct</span>
                            ) : (
                              <div className="grid gap-1">
                                {h.evidence.map((ev, eIdx) => (
                                  <div key={`hop-${idx}-ev-${eIdx}`}>
                                    <KgTargetLink target={ev.target}>{ev.label}</KgTargetLink>{" "}
                                    {ev.extractor && (
                                      <span className="text-muted">({ev.extractor})</span>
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
              )}
            </section>
          ) : null}
        </>
      )}

      {khopEnabled && (
        <>
          <p className="mb-3 text-sm text-muted">{KG_GRAPH_KHOP_UNTRUSTED_BANNER}</p>
          {khopQuery.isError && (
            <p role="alert" className="my-4 text-sm text-danger">
              {khopQuery.error.message}{" "}
              <button type="button" className="btn ml-2" onClick={() => void khopQuery.refetch()}>
                Try again
              </button>
            </p>
          )}
          {khopQuery.isPending ? (
            <p role="status" className="text-sm text-muted">
              Loading k-hop neighbourhood…
            </p>
          ) : !khopQuery.isError && khopQuery.data ? (
            <section
              aria-labelledby="khop-res-h"
              className="rounded-lg border border-line bg-surface p-4"
            >
              <h2 id="khop-res-h" className="mb-1 flex flex-wrap items-center gap-2 text-lg font-semibold">
                <span>k-hop subgraph</span>
                <span className="chip">{khopQuery.data.nodes.length} nodes</span>
                <span className="chip">{khopQuery.data.edges.length} edges</span>
                <span className="chip">{khopQuery.data.hops_completed} hops</span>
                {khopQuery.data.truncated && (
                  <span className="chip chip-warn">
                    truncated
                    {khopQuery.data.truncation_reason
                      ? `: ${khopQuery.data.truncation_reason}`
                      : ""}
                  </span>
                )}
              </h2>
              <p className="mb-3 text-xs text-muted">
                Visited edges: {khopQuery.data.visited_edges}.
              </p>

              {khopQuery.data.svg && (
                <KgSvg
                  diagram={khopQuery.data.svg}
                  ariaLabel="Bounded k-hop graph"
                  onNavigate={handleSvgNavigate}
                />
              )}

              <div className="mt-4 grid gap-4 lg:grid-cols-2">
                <div>
                  <h3 className="mb-2 text-sm font-semibold">
                    Nodes <span className="chip">{khopQuery.data.nodes.length}</span>
                  </h3>
                  {khopQuery.data.nodes.length === 0 ? (
                    <p className="text-sm text-muted">No visible nodes found for those seeds.</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Node</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Kind</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Visibility</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Expand</th>
                          </tr>
                        </thead>
                        <tbody>
                          {khopQuery.data.nodes.map((n) => (
                            <tr
                              key={n.id}
                              className="border-b border-line last:border-b-0 hover:bg-hover"
                            >
                              <td className="px-2 py-1.5">
                                <KgTargetLink target={n.target}>{n.label}</KgTargetLink>
                                {n.external_id && (
                                  <div className="font-mono text-xs text-muted">
                                    {n.external_id}
                                  </div>
                                )}
                              </td>
                              <td className="px-2 py-1.5">
                                <span className="chip">{n.kind}</span>
                              </td>
                              <td className="px-2 py-1.5">
                                <span className="chip">{n.visibility}</span>
                              </td>
                              <td className="px-2 py-1.5">
                                {safeSegment(n.id) ? (
                                  <Link to="/kg/graph" search={{ mode: "khop", seed: n.id }}>
                                    seed
                                  </Link>
                                ) : (
                                  <span className="text-muted">—</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div>
                  <h3 className="mb-2 text-sm font-semibold">
                    Edges <span className="chip">{khopQuery.data.edges.length}</span>
                  </h3>
                  {khopQuery.data.edges.length === 0 ? (
                    <p className="text-sm text-muted">No edges in this subgraph.</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Source</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Kind</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Target</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">State</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Weight</th>
                          </tr>
                        </thead>
                        <tbody>
                          {khopQuery.data.edges.map((e, idx) => (
                            <tr
                              key={`${e.src_id}-${e.kind}-${e.dst_id}-${idx}`}
                              className="border-b border-line last:border-b-0 hover:bg-hover"
                            >
                              <td className="px-2 py-1.5">
                                <KgTargetLink target={e.src_target}>{e.src_label}</KgTargetLink>
                              </td>
                              <td className="px-2 py-1.5">
                                <code>{e.kind}</code>
                              </td>
                              <td className="px-2 py-1.5">
                                <KgTargetLink target={e.dst_target}>{e.dst_label}</KgTargetLink>
                              </td>
                              <td className="px-2 py-1.5">
                                <span className="chip">{e.state}</span>
                              </td>
                              <td className="px-2 py-1.5">{e.weight}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            </section>
          ) : null}
        </>
      )}

      {!pathEnabled && !khopEnabled && (
        <>
          <p className="mb-2 text-sm text-muted">{KG_SEARCH_UNTRUSTED_BANNER}</p>
          <p className="text-sm text-muted">
            Enter two entities to trace a bounded <code>kg_path</code>, or one or more seed node ids
            to explore a bounded <code>k_hop</code> neighbourhood.
          </p>
        </>
      )}
    </>
  );
}
