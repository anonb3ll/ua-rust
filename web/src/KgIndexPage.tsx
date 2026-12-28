import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import {
  KG_COMMUNITY_UNTRUSTED_BANNER,
  KG_SEARCH_UNTRUSTED_BANNER,
  type KgIndexSearch,
  kgNodeKeys,
  kgOverviewQuery,
  kgSearchQuery,
  type KgSearchMode,
  parseKgIndexSearch,
  safeSegment,
} from "./kg";
import { KgEntityLink, KgSubnav, KgTargetLink } from "./KgSvg";

export function KgIndexPage({
  search,
  onSearch,
}: {
  search: KgIndexSearch;
  onSearch: (next: KgIndexSearch) => void;
}) {
  const queryClient = useQueryClient();
  const [q, setQ] = useState(search.q ?? "");
  const [cls, setCls] = useState(search.class ?? "");
  const [predicate, setPredicate] = useState(search.predicate ?? "");
  const [mode, setMode] = useState<KgSearchMode>(search.mode ?? "local");
  const [worldAt, setWorldAt] = useState(search.world_at ?? "");
  const [asOf, setAsOf] = useState(search.as_of ?? "");
  const [includeProposed, setIncludeProposed] = useState(Boolean(search.include_proposed));
  const [explain, setExplain] = useState(Boolean(search.explain));

  useEffect(() => {
    setQ(search.q ?? "");
    setCls(search.class ?? "");
    setPredicate(search.predicate ?? "");
    setMode(search.mode ?? "local");
    setWorldAt(search.world_at ?? "");
    setAsOf(search.as_of ?? "");
    setIncludeProposed(Boolean(search.include_proposed));
    setExplain(Boolean(search.explain));
  }, [
    search.q,
    search.class,
    search.predicate,
    search.mode,
    search.world_at,
    search.as_of,
    search.include_proposed,
    search.explain,
  ]);

  const hasQuery = Boolean(search.q);
  const searchQuery = useQuery({
    ...kgSearchQuery(search),
    enabled: hasQuery,
  });
  const overviewQuery = useQuery({
    ...kgOverviewQuery(),
    enabled: !hasQuery,
  });

  const isFetching = hasQuery ? searchQuery.isFetching : overviewQuery.isFetching;

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(
      parseKgIndexSearch({
        q,
        class: cls,
        predicate,
        mode,
        world_at: worldAt,
        as_of: asOf,
        include_proposed: includeProposed ? "1" : undefined,
        explain: explain ? "1" : undefined,
      }),
    );
  }

  function handleClear() {
    setQ("");
    setCls("");
    setPredicate("");
    setMode("local");
    setWorldAt("");
    setAsOf("");
    setIncludeProposed(false);
    setExplain(false);
    onSearch({});
  }

  const hasFilter = Boolean(
    search.q ||
      search.class ||
      search.predicate ||
      search.mode ||
      search.world_at ||
      search.as_of ||
      search.include_proposed ||
      search.explain,
  );

  return (
    <>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Knowledge Graph</h1>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/kg" className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={isFetching}
            onClick={() => {
              queryClient.removeQueries({ queryKey: kgNodeKeys.all });
              void (hasQuery ? searchQuery.refetch() : overviewQuery.refetch());
            }}
          >
            {isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <KgSubnav current="search" />

      <p className="mb-4 text-sm text-muted">{KG_SEARCH_UNTRUSTED_BANNER}</p>

      <form
        role="search"
        aria-label="Search knowledge graph"
        onSubmit={handleSubmit}
        className="mb-5 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Query
          <input
            type="search"
            name="q"
            className="field w-60"
            value={q}
            placeholder="entity, alias, or fact words"
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Classes
          <input
            type="text"
            name="class"
            className="field w-40"
            value={cls}
            placeholder="Service,Person"
            onChange={(e) => setCls(e.target.value)}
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
          Mode
          <select
            name="mode"
            className="field"
            value={mode}
            onChange={(e) => setMode(e.target.value === "global" ? "global" : "local")}
          >
            <option value="local">local</option>
            <option value="global">global</option>
          </select>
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
            checked={includeProposed}
            onChange={(e) => setIncludeProposed(e.target.checked)}
          />
          Include proposed
        </label>
        <label className="flex min-h-9 items-center gap-2 text-xs text-muted">
          <input
            type="checkbox"
            name="explain"
            checked={explain}
            onChange={(e) => setExplain(e.target.checked)}
          />
          Explain paths
        </label>
        <button type="submit" className="btn btn-primary">
          Search
        </button>
        {hasFilter && (
          <button type="button" className="btn" onClick={handleClear}>
            Clear
          </button>
        )}
      </form>

      {hasQuery ? (
        <>
          {searchQuery.isError && (
            <p role="alert" className="my-4 text-sm text-danger">
              {searchQuery.error.message}{" "}
              <button type="button" className="btn ml-2" onClick={() => void searchQuery.refetch()}>
                Try again
              </button>
            </p>
          )}

          {searchQuery.isPending ? (
            <p role="status" className="text-sm text-muted">
              Searching knowledge graph…
            </p>
          ) : !searchQuery.isError && searchQuery.data ? (
            <div className="grid gap-5">
              <section
                aria-labelledby="legs-h"
                className="rounded-lg border border-line bg-surface p-4"
              >
                <h2 id="legs-h" className="text-lg font-semibold">
                  Search results <span className="chip">{searchQuery.data.results.length}</span>
                </h2>
                <p className="mt-1 text-xs text-muted">
                  Mode: <code>{searchQuery.data.mode}</code> · Candidates:{" "}
                  {searchQuery.data.legs.total_candidates} · Lexical entities:{" "}
                  {searchQuery.data.legs.lexical_entities} · Lexical facts:{" "}
                  {searchQuery.data.legs.lexical_facts} · Semantic:{" "}
                  {searchQuery.data.legs.semantic_candidates} · Graph:{" "}
                  {searchQuery.data.legs.graph_candidates} · Community leg:{" "}
                  <code>{searchQuery.data.legs.community_leg}</code>
                </p>

                {searchQuery.data.results.length === 0 ? (
                  <p className="mt-3 text-sm text-muted">No visible entities matched.</p>
                ) : (
                  <ol className="mt-3 grid list-none gap-3 p-0 text-sm">
                    {searchQuery.data.results.map((hit) => (
                      <li
                        key={hit.id || hit.external_id}
                        className="rounded-md border border-line bg-raised p-3"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <KgEntityLink id={hit.id} label={hit.label} className="font-semibold" />
                          {hit.class && <span className="chip">{hit.class}</span>}
                          {hit.visibility && <span className="chip">{hit.visibility}</span>}
                          {hit.score && (
                            <span className="text-xs text-muted">· score {hit.score}</span>
                          )}
                          {hit.legs.map((leg) => (
                            <span key={leg} className="chip chip-ok">
                              {leg}
                            </span>
                          ))}
                        </div>
                        <div className="mt-1 font-mono text-xs text-muted">
                          {hit.external_id}
                          {safeSegment(hit.id) && (
                            <>
                              {" "}
                              ·{" "}
                              <Link to="/kg/graph" search={{ mode: "khop", seed: hit.id }}>
                                k-hop
                              </Link>
                            </>
                          )}
                        </div>
                        {hit.aliases.length > 0 && (
                          <div className="mt-1 text-xs text-muted">
                            Aliases: {hit.aliases.join(", ")}
                          </div>
                        )}
                        {hit.facts.length > 0 && (
                          <ul className="mt-2 list-disc space-y-1 pl-5 text-xs">
                            {hit.facts.map((f, idx) => (
                              <li key={`${hit.id}-fact-${idx}`}>
                                <code>{f.predicate}</code>{" "}
                                {f.counterparty_id ? (
                                  <>
                                    {f.direction === "in" ? "← " : "→ "}
                                    <KgEntityLink
                                      id={f.counterparty_id}
                                      label={f.counterparty_label || f.counterparty_id}
                                    />
                                  </>
                                ) : f.literal_value ? (
                                  <>
                                    = <code>{f.literal_value}</code>
                                  </>
                                ) : (
                                  f.sentence
                                )}{" "}
                                <span className="text-muted">
                                  ({f.world_span}, conf {f.confidence})
                                </span>
                              </li>
                            ))}
                          </ul>
                        )}
                        {hit.explain_path.length > 0 && (
                          <details className="mt-2 text-xs">
                            <summary className="cursor-pointer text-muted">
                              Explanation path from {hit.explain_seed_label} ({hit.explain_hops}{" "}
                              hops)
                            </summary>
                            <ul className="mt-1.5 list-disc space-y-1 pl-5">
                              {hit.explain_path.map((h, idx) => (
                                <li key={`${hit.id}-hop-${idx}`}>
                                  <KgEntityLink
                                    id={h.subject_id}
                                    label={h.subject_label || h.subject_id}
                                  />{" "}
                                  <code>{h.predicate}</code>{" "}
                                  <KgEntityLink
                                    id={h.object_id}
                                    label={h.object_label || h.object_id}
                                  />{" "}
                                  <span className="text-muted">
                                    (conf {h.confidence}, {h.world_span})
                                  </span>
                                  {h.evidence.map((ev, eIdx) => (
                                    <span key={`${hit.id}-ev-${idx}-${eIdx}`} className="chip ml-1.5">
                                      <KgTargetLink target={ev.target}>{ev.label}</KgTargetLink>
                                      {ev.extractor ? ` (${ev.extractor})` : ""}
                                    </span>
                                  ))}
                                </li>
                              ))}
                            </ul>
                          </details>
                        )}
                      </li>
                    ))}
                  </ol>
                )}
              </section>

              {searchQuery.data.communities.length > 0 && (
                <section
                  aria-labelledby="comm-h"
                  className="rounded-lg border border-line bg-surface p-4"
                >
                  <h2 id="comm-h" className="text-lg font-semibold">
                    Community summaries{" "}
                    <span className="chip">{searchQuery.data.communities.length}</span>
                  </h2>
                  <p className="mt-1 text-sm text-muted">{KG_COMMUNITY_UNTRUSTED_BANNER}</p>
                  <div className="mt-3 grid gap-3">
                    {searchQuery.data.communities.map((c) => (
                      <article
                        key={c.external_id}
                        className="rounded-md border border-line bg-raised p-3"
                      >
                        <h3 className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                          <code>{c.external_id}</code>
                          <span className="chip">{c.member_count} members</span>
                          <span className="chip">{c.fact_count} facts</span>
                        </h3>
                        <pre className="mt-2 overflow-x-auto whitespace-pre-wrap font-mono text-xs text-fg">
                          {c.summary}
                        </pre>
                      </article>
                    ))}
                  </div>
                </section>
              )}
            </div>
          ) : null}
        </>
      ) : (
        <>
          {overviewQuery.isError && (
            <p role="alert" className="my-4 text-sm text-danger">
              {overviewQuery.error.message}{" "}
              <button
                type="button"
                className="btn ml-2"
                onClick={() => void overviewQuery.refetch()}
              >
                Try again
              </button>
            </p>
          )}

          {overviewQuery.isPending ? (
            <p role="status" className="text-sm text-muted">
              Loading knowledge graph overview…
            </p>
          ) : !overviewQuery.isError && overviewQuery.data ? (
            <div className="grid gap-5">
              <section
                aria-labelledby="review-summary-h"
                className="rounded-lg border border-line bg-surface p-4 text-sm"
              >
                <h2 id="review-summary-h" className="mb-2 text-lg font-semibold">
                  Review summary
                </h2>
                {overviewQuery.data.reviewCounts.ok ? (
                  <p className="flex flex-wrap items-center gap-2">
                    <Link to="/kg/review">Open review queue</Link>:
                    <span
                      className={`chip ${overviewQuery.data.reviewCounts.data.proposed_facts_count > 0 ? "chip-warn" : ""}`}
                    >
                      {overviewQuery.data.reviewCounts.data.proposed_facts_label} proposed facts
                    </span>
                    <span
                      className={`chip ${overviewQuery.data.reviewCounts.data.proposed_merges_count > 0 ? "chip-warn" : ""}`}
                    >
                      {overviewQuery.data.reviewCounts.data.proposed_merges_label} proposed merges
                    </span>
                    <span
                      className={`chip ${overviewQuery.data.reviewCounts.data.proposed_contradictions_count > 0 ? "chip-warn" : ""}`}
                    >
                      {overviewQuery.data.reviewCounts.data.proposed_contradictions_label}{" "}
                      contradictions
                    </span>
                    {overviewQuery.data.ontology.ok && (
                      <span
                        className={`chip ${overviewQuery.data.ontology.data.draft_ontology_count > 0 ? "chip-warn" : ""}`}
                      >
                        {overviewQuery.data.ontology.data.draft_ontology_count} ontology drafts
                      </span>
                    )}
                  </p>
                ) : (
                  <>
                    <p className="flex flex-wrap items-center gap-2">
                      <Link to="/kg/review">Open review queue</Link>:
                      <span className="chip chip-bad">review queue unavailable</span>
                      {overviewQuery.data.ontology.ok && (
                        <span
                          className={`chip ${overviewQuery.data.ontology.data.draft_ontology_count > 0 ? "chip-warn" : ""}`}
                        >
                          {overviewQuery.data.ontology.data.draft_ontology_count} ontology drafts
                        </span>
                      )}
                    </p>
                    <p role="alert" className="mt-2 text-sm text-danger">
                      {overviewQuery.data.reviewCounts.error.message}
                    </p>
                  </>
                )}
              </section>

              {overviewQuery.data.ontology.ok ? (
                <div className="grid gap-5 lg:grid-cols-2">
                  <section
                    aria-labelledby="classes-h"
                    className="rounded-lg border border-line bg-surface p-4"
                  >
                    <h2 id="classes-h" className="mb-3 text-lg font-semibold">
                      Classes <span className="chip">{overviewQuery.data.ontology.data.classes.length}</span>
                    </h2>
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Name</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Parent</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">State</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Description</th>
                          </tr>
                        </thead>
                        <tbody>
                          {overviewQuery.data.ontology.data.classes.map((c) => (
                            <tr
                              key={c.name}
                              className="border-b border-line last:border-b-0 hover:bg-hover"
                            >
                              <td className="px-2 py-1.5">
                                {c.state === "published" ? (
                                  <Link to="/kg" search={{ q: c.name, class: c.name }}>
                                    <code>{c.name}</code>
                                  </Link>
                                ) : (
                                  <code>{c.name}</code>
                                )}
                              </td>
                              <td className="px-2 py-1.5">
                                <code>{c.parent}</code>
                              </td>
                              <td className="px-2 py-1.5">
                                <span
                                  className={`chip ${c.state === "draft" ? "chip-warn" : "chip-ok"}`}
                                >
                                  {c.state}
                                </span>
                              </td>
                              <td className="px-2 py-1.5 text-muted">{c.description}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>

                  <section
                    aria-labelledby="preds-h"
                    className="rounded-lg border border-line bg-surface p-4"
                  >
                    <h2 id="preds-h" className="mb-3 text-lg font-semibold">
                      Predicates{" "}
                      <span className="chip">
                        {overviewQuery.data.ontology.data.predicates.length}
                      </span>
                    </h2>
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Name</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Domain → Range</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">State</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Description</th>
                          </tr>
                        </thead>
                        <tbody>
                          {overviewQuery.data.ontology.data.predicates.map((p) => (
                            <tr
                              key={p.name}
                              className="border-b border-line last:border-b-0 hover:bg-hover"
                            >
                              <td className="px-2 py-1.5">
                                <code>{p.name}</code>
                              </td>
                              <td className="px-2 py-1.5 font-mono text-xs">
                                {p.domain} → {p.range} ({p.cardinality})
                              </td>
                              <td className="px-2 py-1.5">
                                <span
                                  className={`chip ${p.state === "draft" ? "chip-warn" : "chip-ok"}`}
                                >
                                  {p.state}
                                </span>
                              </td>
                              <td className="px-2 py-1.5 text-muted">{p.description}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                </div>
              ) : (
                <section
                  aria-labelledby="ontology-err-h"
                  className="rounded-lg border border-line bg-surface p-4"
                >
                  <h2 id="ontology-err-h" className="mb-2 text-lg font-semibold">
                    Ontology vocabulary
                  </h2>
                  <p role="alert" className="text-sm text-danger">
                    {overviewQuery.data.ontology.error.message}
                  </p>
                </section>
              )}
            </div>
          ) : null}
        </>
      )}
    </>
  );
}
