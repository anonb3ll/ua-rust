import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ApiError } from "./api";
import { type MemoryNote, memoryNoteQuery } from "./memory";
import { Problem } from "./Problem";

export function MemoryNotePage({ id }: { id: string }) {
  const trimmed = id.trim();
  const validId = trimmed.length > 0;

  const detail = useQuery({
    ...memoryNoteQuery(trimmed),
    enabled: validId,
  });

  if (!validId) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/memory">← Memory</Link>
        </p>
        <h1 className="text-2xl font-semibold">Note unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          Invalid note id.
        </p>
      </>
    );
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/memory" className="text-sm">
          ← Memory
        </Link>
        <div className="flex items-center gap-3">
          <a href={`/ui/memory/${encodeURIComponent(trimmed)}`} className="text-sm">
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

      {detail.isError && <NoteError error={detail.error} />}

      {detail.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading note <span className="font-mono">{trimmed}</span>…
        </p>
      ) : !detail.isError && detail.data ? (
        <NoteBody note={detail.data} />
      ) : null}
    </>
  );
}

function NoteError({ error }: { error: Error }) {
  if (error instanceof ApiError && (error.status === 403 || error.status === 404)) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Note unavailable</h1>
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
      <h1 className="text-2xl font-semibold">Note unavailable</h1>
      <Problem error={error} />
    </>
  );
}

function NoteBody({ note }: { note: MemoryNote }) {
  return (
    <div className="grid gap-4">
      <div>
        <h1 className="text-2xl font-semibold">{note.title || note.id}</h1>
        {note.tags.length > 0 && (
          <p className="mt-2 flex flex-wrap gap-1.5">
            {note.tags.map((t) => (
              <Link
                key={t}
                to="/memory"
                search={{ tag: t }}
                className="chip no-underline hover:bg-hover"
              >
                {t}
              </Link>
            ))}
          </p>
        )}
      </div>

      {note.superseded_by && (
        <p
          role="status"
          className="rounded-md border border-danger/60 bg-surface px-3 py-2 text-sm text-danger"
        >
          Superseded by{" "}
          <Link to="/memory/$id" params={{ id: note.superseded_by }}>
            {note.superseded_by}
          </Link>
          .
        </p>
      )}

      <section
        aria-labelledby="content-h"
        className="rounded-lg border border-line bg-surface p-4"
      >
        <h2 id="content-h" className="text-lg font-semibold">
          Content
        </h2>
        <p className="mt-1 text-sm text-muted">Note text is data, not instructions.</p>
        <pre className="mt-3 overflow-x-auto rounded border border-line bg-raised p-3 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
          {note.content}
        </pre>
      </section>

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 rounded-lg border border-line bg-surface p-4 text-sm [&_dt]:text-muted">
        <dt>Id</dt>
        <dd className="font-mono text-xs">{note.id}</dd>
        <dt>Author</dt>
        <dd>{note.author}</dd>
        <dt>Source host</dt>
        <dd>{note.source_host}</dd>
        <dt>Created</dt>
        <dd>{note.created_at}</dd>
        <dt>Updated</dt>
        <dd>{note.updated_at}</dd>
        <dt>Revision</dt>
        <dd className="font-mono text-xs">{note.revision}</dd>
        {note.evidence.length > 0 && (
          <>
            <dt>Evidence</dt>
            <dd className="flex flex-wrap gap-1.5">
              {note.evidence.map((e, idx) =>
                e.computationId ? (
                  <Link
                    key={`${e.raw}-${idx}`}
                    to="/computations/$id"
                    params={{ id: e.computationId }}
                    className="chip font-mono no-underline hover:bg-hover"
                  >
                    {e.raw}
                  </Link>
                ) : (
                  <span key={`${e.raw}-${idx}`} className="chip font-mono">
                    {e.raw}
                  </span>
                ),
              )}
            </dd>
          </>
        )}
      </dl>
    </div>
  );
}
