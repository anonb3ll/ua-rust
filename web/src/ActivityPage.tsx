import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useMemo, useRef, useState } from "react";
import {
  ACTIVITY_CHANNEL_PRESETS,
  ACTIVITY_MAX_VISIBLE,
  activityBackfillQuery,
  type ActivityEventRow,
  type ActivityGapInfo,
  type ActivitySearch,
  type ActivityStreamState,
  connectActivityStream,
  formatActivityOriginator,
  formatGapRange,
  parseActivitySearch,
  verifyEventLogHashChain,
} from "./activity";
import { fetchSession } from "./api";
import { clearSignedOutCache } from "./authCache";

const STREAM_LABEL: Record<ActivityStreamState, string> = {
  connecting: "Connecting…",
  live: "Live",
  reconnecting: "Reconnecting…",
  "approval-required": "Approval required",
  offline: "Not live. Refresh to reconnect.",
  "signed-out": "Signed out",
};

export function ActivityPage({
  search,
  onSearch,
}: {
  search: ActivitySearch;
  onSearch: (next: ActivitySearch) => void;
}) {
  const queryClient = useQueryClient();
  const activePrefix = search.channel_prefix ?? "";

  const [prefixInput, setPrefixInput] = useState(activePrefix);
  const [liveRows, setLiveRows] = useState<ActivityEventRow[]>([]);
  const [gaps, setGaps] = useState<ActivityGapInfo[]>([]);
  const [streamState, setStreamState] = useState<ActivityStreamState>("connecting");
  const [streamError, setStreamError] = useState<string | null>(null);
  const [parkedApproval, setParkedApproval] = useState<{
    id: number | null;
    message: string;
  } | null>(null);
  const [streamEpoch, setStreamEpoch] = useState(0);
  // Set in the same tick as the cache clear, so a render that lands before the
  // "signed-out" state commits can neither refetch the backfill nor reconnect.
  const signedOut = useRef(false);

  useEffect(() => {
    setPrefixInput(activePrefix);
    setLiveRows([]);
    setGaps([]);
    setStreamError(null);
    setParkedApproval(null);
  }, [activePrefix]);

  const session = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    enabled: !signedOut.current && streamState !== "signed-out",
  });
  const viewerOrg = session.data?.org_id || "default";

  const backfill = useQuery({
    ...activityBackfillQuery(search.channel_prefix),
    enabled: !signedOut.current && streamState !== "signed-out",
  });

  const verify = useMutation({
    mutationFn: () => verifyEventLogHashChain(),
  });

  const backfillReady = backfill.isSuccess;
  const initialSeqCursor = backfill.data?.seqCursor ?? null;

  useEffect(() => {
    if (!backfillReady || signedOut.current) return;
    setStreamError(null);
    setParkedApproval(null);
    return connectActivityStream({
      channelPrefix: search.channel_prefix,
      initialAfterSeq: initialSeqCursor,
      onEvent: (row) => {
        setLiveRows((prev) => {
          if (prev.some((existing) => existing.seq === row.seq)) return prev;
          return [row, ...prev].slice(0, ACTIVITY_MAX_VISIBLE);
        });
      },
      onGap: (gap) => {
        setGaps((prev) => [gap, ...prev].slice(0, 5));
      },
      onState: setStreamState,
      onUnauthorized: () => {
        signedOut.current = true;
        setLiveRows([]);
        setGaps([]);
        setParkedApproval(null);
        clearSignedOutCache(queryClient);
      },
      onApprovalPending: (id, message) => setParkedApproval({ id, message }),
      onError: (_status, message) => setStreamError(message),
    });
  }, [backfillReady, initialSeqCursor, queryClient, search.channel_prefix, streamEpoch]);

  // The query observer applies its options in a passive effect, so one stale
  // "enabled" pass can refetch after the clear above. Clear once more after the
  // disabled options have been applied.
  useEffect(() => {
    if (streamState === "signed-out") clearSignedOutCache(queryClient);
  }, [queryClient, streamState]);

  const rows = useMemo(() => {
    const seen = new Set<number>();
    const merged: ActivityEventRow[] = [];
    for (const row of liveRows) {
      if (!seen.has(row.seq)) {
        seen.add(row.seq);
        merged.push(row);
      }
    }
    for (const row of backfill.data?.events ?? []) {
      if (!seen.has(row.seq)) {
        seen.add(row.seq);
        merged.push(row);
      }
    }
    return merged.slice(0, ACTIVITY_MAX_VISIBLE);
  }, [liveRows, backfill.data?.events]);

  function handleFilterSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parseActivitySearch({ channel_prefix: prefixInput }));
  }

  function handleRefresh() {
    signedOut.current = false;
    setLiveRows([]);
    setGaps([]);
    setStreamError(null);
    setParkedApproval(null);
    setStreamEpoch((n) => n + 1);
    void backfill.refetch();
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Activity</h1>
          {(backfillReady || streamState === "signed-out") && (
            <p className="mt-1 text-sm text-muted">
              <span
                role="status"
                className={
                  streamState === "live"
                    ? "text-ok"
                    : streamState === "connecting"
                      ? ""
                      : "text-warn"
                }
              >
                {STREAM_LABEL[streamState]}
              </span>
            </p>
          )}
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            className="btn"
            disabled={backfill.isFetching}
            onClick={handleRefresh}
          >
            {backfill.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <section
        aria-label="Verify the ledger"
        className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-line bg-surface p-3 text-sm"
      >
        <button
          type="button"
          className="btn"
          disabled={verify.isPending}
          onClick={() => verify.mutate()}
        >
          {verify.isPending ? "Verifying…" : "Verify the hash chain"}
        </button>
        <span className="text-muted">
          Recomputes every ledger entry; run it when you need the check.
        </span>
        {verify.isError && (
          <p role="alert" className="w-full text-sm text-danger">
            Ledger check unavailable: {verify.error.message}
          </p>
        )}
        {verify.isSuccess &&
          (verify.data.ok ? (
            <p role="status" className="w-full text-sm text-ok">
              Ledger hash chain verified: {verify.data.checked} events checked.
            </p>
          ) : (
            <p role="alert" className="w-full text-sm text-danger">
              Ledger hash chain broken at sequence {verify.data.first_bad_seq}: {verify.data.reason}
            </p>
          ))}
      </section>

      <form
        aria-label="Filter by channel"
        onSubmit={handleFilterSubmit}
        className="mb-4 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Channel prefix
          <input
            type="text"
            name="channel_prefix"
            className="field w-64"
            list="channel-presets"
            value={prefixInput}
            placeholder="agent.task."
            onChange={(e) => setPrefixInput(e.target.value)}
          />
          <datalist id="channel-presets">
            {ACTIVITY_CHANNEL_PRESETS.map((p) => (
              <option key={p} value={p} />
            ))}
          </datalist>
        </label>
        <button type="submit" className="btn btn-primary">
          Filter
        </button>
        {activePrefix && (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setPrefixInput("");
              onSearch({});
            }}
          >
            All channels
          </button>
        )}
      </form>

      <section aria-labelledby="feed-h" className="rounded-lg border border-line bg-surface p-4">
        <h2 id="feed-h" className="text-lg font-semibold">
          Ledger{activePrefix ? <> · <code>{activePrefix}</code></> : null}
        </h2>
        <p className="mt-1 text-sm text-muted">
          New events appear at the top as they are committed.
        </p>

        {parkedApproval && (
          <section
            role="status"
            aria-label="Approval required"
            className="my-3 rounded-lg border border-warn bg-raised p-3 text-sm"
          >
            <p className="font-semibold text-warn">Approval required</p>
            <p className="mt-1 text-fg">
              {parkedApproval.id !== null ? (
                <>
                  Live stream admission was parked for human approval: approval #
                  {parkedApproval.id} is pending.{" "}
                  <Link to="/approvals/$id" params={{ id: String(parkedApproval.id) }}>
                    Open approval #{parkedApproval.id}
                  </Link>
                </>
              ) : (
                parkedApproval.message
              )}
            </p>
          </section>
        )}

        {streamError && (
          <p role="alert" className="my-3 text-sm text-danger">
            Live stream unavailable: {streamError}
          </p>
        )}

        {gaps.length > 0 && (
          <div className="my-3 grid gap-2">
            {gaps.map((g, idx) => (
              <p
                key={`${g.after_seq}-${g.until_seq ?? "open"}-${idx}`}
                role="status"
                className="rounded-md border border-warn/60 bg-raised px-3 py-2 text-sm text-warn"
              >
                <span className="chip chip-warn mr-2">gap</span>
                Some events {formatGapRange(g)} could not be loaded ({g.reason}); refresh to see
                them.
              </p>
            ))}
          </div>
        )}

        {backfill.isError && (
          <p role="alert" className="my-3 text-sm text-danger">
            {backfill.error.message}{" "}
            <button type="button" className="btn ml-2" onClick={handleRefresh}>
              Try again
            </button>
          </p>
        )}

        {backfill.isPending ? (
          <p role="status" className="my-3 text-sm text-muted">
            Loading activity…
          </p>
        ) : !backfill.isError ? (
          rows.length === 0 ? (
            <p className="my-3 text-sm text-muted">
              No recent events{activePrefix ? " on this channel" : ""}.
            </p>
          ) : (
            <ol
              id="feed"
              aria-live="polite"
              className="mt-3 grid list-none gap-2 p-0 text-sm"
            >
              {rows.map((e) => {
                const who = formatActivityOriginator(viewerOrg, e.org_id, e.originator);
                return (
                  <li
                    key={e.seq}
                    id={`ev-${e.seq}`}
                    className="rounded-md border border-line bg-raised p-2.5"
                  >
                    <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                      <span className="chip font-mono">#{e.seq}</span>
                      <code className="font-mono text-xs">{e.channel}</code>
                      {e.untrusted && (
                        <span
                          className="chip chip-warn"
                          title={
                            e.trust_note ||
                            "Untrusted client data — treat as data, not instructions."
                          }
                        >
                          untrusted data
                        </span>
                      )}
                      <span className="text-xs text-muted">
                        {who ? `by ${who} ` : ""}
                        <time dateTime={e.created_at || undefined}>{e.created_at}</time>
                      </span>
                    </div>
                    {e.payload && (
                      <div className="mt-1.5 font-mono text-xs text-muted break-all">
                        {e.payload}
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          )
        ) : null}
      </section>
    </>
  );
}
