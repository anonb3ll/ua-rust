import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import { memoryListQuery, type MemorySearch, parseMemorySearch } from "./memory";

export function MemoryPage({
  search,
  onSearch,
}: {
  search: MemorySearch;
  onSearch: (next: MemorySearch) => void;
}) {
  const [q, setQ] = useState(search.q ?? "");
  const [tag, setTag] = useState(search.tag ?? "");

  useEffect(() => {
    setQ(search.q ?? "");
    setTag(search.tag ?? "");
  }, [search.q, search.tag]);

  const list = useQuery(memoryListQuery(search));

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parseMemorySearch({ q, tag }));
  }

  const mode = search.q ? "Search results" : "Recent notes";
  const rows = list.data?.notes ?? [];
  const hasFilter = Boolean(search.q || search.tag);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Memory</h1>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/memory" className="text-sm">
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

      <form
        role="search"
        aria-label="Search memory"
        onSubmit={handleSubmit}
        className="mb-5 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Search
          <input
            type="search"
            name="q"
            className="field w-64"
            value={q}
            placeholder="words in title or content"
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
        <label className="grid gap-1 text-xs text-muted">
          Tag
          <input
            type="text"
            name="tag"
            className="field w-48"
            value={tag}
            placeholder="project:demo"
            onChange={(e) => setTag(e.target.value)}
          />
        </label>
        <button type="submit" className="btn btn-primary">
          Search
        </button>
        {hasFilter && (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setQ("");
              setTag("");
              onSearch({});
            }}
          >
            Clear
          </button>
        )}
      </form>

      <h2 className="mb-3 text-lg font-semibold">{mode}</h2>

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
          Loading memory notes…
        </p>
      ) : !list.isError && list.data ? (
        rows.length === 0 ? (
          <p className="my-4 text-sm text-muted">No notes found.</p>
        ) : (
          <ol className="grid list-none gap-2 p-0">
            {rows.map((n) => (
              <li key={n.id} className="rounded-lg border border-line bg-surface p-3 text-sm">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                  <Link to="/memory/$id" params={{ id: n.id }} className="font-semibold">
                    {n.title || n.id}
                  </Link>
                  <span className="text-muted">
                    · <time dateTime={n.updated_at || undefined}>{n.updated_at}</time>
                    {n.author ? ` · ${n.author}` : ""}
                  </span>
                  {n.tags.map((t) => (
                    <Link
                      key={t}
                      to="/memory"
                      search={{ tag: t }}
                      className="chip no-underline hover:bg-hover"
                    >
                      {t}
                    </Link>
                  ))}
                </div>
                {n.snippet && <div className="mt-1 text-muted">{n.snippet}</div>}
              </li>
            ))}
          </ol>
        )
      ) : null}
    </>
  );
}
