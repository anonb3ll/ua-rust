import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { nodeItemQuery, summarizeNodeReceipt } from "./runs";

interface NodeRunAnswerProps {
  /** Parsed `nd-...` item id when the run is backed by a node queue item; `null` for local harness or non-node runs. */
  itemId: string | null;
  /** Optional local harness name (when known, e.g. on RunDetailPage). */
  harness?: string | null;
  /** Optional run status fallback when no receipt is present. */
  runStatus?: string | null;
  /** Controls framing so the block fits inside both TaskDrawer's review card and RunDetailPage. */
  variant?: "review" | "detail";
}

/**
 * Displays a node run's receipt answer as strict plain text (never HTML), with
 * exit code, changed-file count, truncation notice, and collapse/expand for
 * long text. Fails plainly without blocking review actions when `node_items`
 * is refused or the run was not backed by a node item.
 */
export function NodeRunAnswer({
  itemId,
  harness,
  runStatus,
  variant = "review",
}: NodeRunAnswerProps) {
  const [expanded, setExpanded] = useState(false);

  useEffect(() => {
    setExpanded(false);
  }, [itemId]);

  const query = useQuery({
    ...nodeItemQuery(itemId ?? ""),
    enabled: itemId !== null,
  });

  const wrapperClass =
    variant === "detail"
      ? "mt-4 rounded-lg border border-line bg-surface p-4 text-sm"
      : "mt-3 rounded border border-line bg-bg p-3 text-sm";

  const headingId = useId();
  const heading =
    variant === "detail" ? (
      <h2 id={headingId} className="text-lg font-semibold">
        Run answer
      </h2>
    ) : (
      <h4 id={headingId} className="text-xs font-semibold uppercase tracking-wide text-muted">
        Run answer
      </h4>
    );

  if (itemId === null) {
    const cleanHarness = harness?.trim();
    const message = cleanHarness
      ? `No node receipt is available for this local harness run (${cleanHarness}).`
      : "No node receipt is available for this run (local harness run or non-node evidence).";
    return (
      <section aria-labelledby={headingId} className={wrapperClass}>
        {heading}
        <p className="mt-1.5 text-xs text-muted">{message}</p>
      </section>
    );
  }

  if (query.isPending) {
    return (
      <section aria-labelledby={headingId} className={wrapperClass}>
        {heading}
        <p role="status" className="mt-1.5 text-xs text-muted">
          Loading run answer…
        </p>
      </section>
    );
  }

  if (query.isError) {
    return (
      <section aria-labelledby={headingId} className={wrapperClass}>
        {heading}
        <p role="alert" className="mt-1.5 text-xs text-warn">
          Could not load the run answer: {query.error.message}
          {variant === "review" ? " You can still accept or send back below." : ""}
        </p>
      </section>
    );
  }

  const summary = summarizeNodeReceipt(query.data?.item, runStatus);
  const filesLabel = `${summary.filesChangedCount} ${summary.filesChangedCount === 1 ? "file" : "files"} changed`;
  const exitChipClass =
    summary.exitCode === null
      ? "chip"
      : summary.exitCode === 0
        ? "chip chip-ok"
        : "chip chip-bad";

  return (
    <section aria-labelledby={headingId} className={wrapperClass}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {heading}
        {summary.hasReceipt && (
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className={exitChipClass}>
              {summary.exitCode !== null ? `exit code ${summary.exitCode}` : "exit code not recorded"}
            </span>
            <span className="chip">{filesLabel}</span>
            {summary.truncated && <span className="chip chip-warn">Output truncated</span>}
          </div>
        )}
      </div>

      {summary.inProgress ? (
        <p className="mt-2 text-xs text-muted">
          No receipt yet — this run is still in progress ({summary.status}).
        </p>
      ) : summary.hasAnswer ? (
        <>
          {summary.truncated && (
            <p className="mt-1.5 text-xs text-warn">
              This output was truncated before saving the receipt.
            </p>
          )}
          <pre className="mt-2 overflow-x-auto rounded border border-line bg-raised p-2.5 font-sans text-sm whitespace-pre-wrap break-words">
            {summary.isLong && !expanded ? summary.previewText : summary.text}
          </pre>
          {summary.reachedCharLimit && (
            <p className="mt-1.5 text-xs text-warn">
              This answer reached the 8,000-character limit, so its end is probably missing.
            </p>
          )}
          {summary.isLong && (
            <div className="mt-2">
              <button
                type="button"
                className="btn text-xs"
                aria-expanded={expanded}
                onClick={() => setExpanded((v) => !v)}
              >
                {expanded ? "Collapse answer" : "Show full answer"}
              </button>
            </div>
          )}
        </>
      ) : (
        <p className="mt-2 text-sm text-warn">This run finished without an answer.</p>
      )}

      {summary.reason && (
        <p className="mt-2 text-xs text-muted wrap-anywhere">Reason: {summary.reason}</p>
      )}

      {summary.filesChangedCount > 0 && (
        <details className="mt-2 text-xs">
          <summary className="cursor-pointer text-muted">
            Changed files ({summary.filesChangedCount})
          </summary>
          <ul className="mt-1.5 grid gap-0.5 pl-4 list-disc">
            {summary.filesModified.map((file, idx) => (
              <li key={`${idx}:${file}`} className="font-mono wrap-anywhere">
                {file}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
