import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import { ApprovalPending } from "./api";
import { approvalKeys } from "./approvals";
import {
  type ComputationCard,
  computationKeys,
  computationListQuery,
  type ComputationsSearch,
  parseComputationsSearch,
  verifyComputationAction,
} from "./computations";

export function ComputationVerifyParkedBanner({
  approvalId,
  onDismiss,
}: {
  approvalId: number;
  onDismiss?: () => void;
}) {
  return (
    <section
      role="status"
      aria-label="Approval required"
      className="my-4 rounded-lg border border-warn bg-surface p-4 text-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="font-semibold text-warn">Approval required</p>
          <p className="mt-1 text-fg">
            Verification was parked for human approval: approval #{approvalId} is pending.{" "}
            <Link to="/approvals/$id" params={{ id: String(approvalId) }}>
              Open approval #{approvalId}
            </Link>
          </p>
        </div>
        {onDismiss && (
          <button type="button" className="btn" onClick={onDismiss}>
            Dismiss
          </button>
        )}
      </div>
    </section>
  );
}

export function ComputationsPage({
  search,
  onSearch,
}: {
  search: ComputationsSearch;
  onSearch: (next: ComputationsSearch) => void;
}) {
  const queryClient = useQueryClient();
  const [metric, setMetric] = useState(search.metric ?? "");
  const [notice, setNotice] = useState<string | null>(null);
  const [parkedId, setParkedId] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    setMetric(search.metric ?? "");
  }, [search.metric]);

  const list = useQuery(computationListQuery(search.metric));

  const verify = useMutation({
    mutationFn: (computationId: string) => verifyComputationAction(computationId),
    onMutate: (computationId) => {
      setNotice(null);
      setParkedId(null);
      setActionError(null);
      setBusyId(computationId);
    },
    onSuccess: (res) => {
      if (res.status === "verified") {
        setNotice("Computation attested: verdict verified.");
      } else {
        setActionError("Computation attestation failed; value withheld.");
      }
      void queryClient.invalidateQueries({ queryKey: computationKeys.all });
      void queryClient.invalidateQueries({ queryKey: approvalKeys.attestation() });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParkedId(err.approvalId);
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    onSettled: () => setBusyId(null),
  });

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parseComputationsSearch({ metric }));
  }

  const cards = list.data ?? [];

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Attested computations</h1>
          <p className="mt-1 text-sm text-muted">
            Governed metric executions and deterministic attestation verdicts. Values are shown only
            when attested; failed computations refuse to display figures.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/computations" className="text-sm">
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
        aria-label="Filter computations"
        onSubmit={handleSubmit}
        className="mb-5 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Metric
          <input
            type="text"
            name="metric"
            className="field w-64"
            maxLength={100}
            value={metric}
            placeholder="e.g. tasks_by_status"
            onChange={(e) => setMetric(e.target.value)}
          />
        </label>
        <button type="submit" className="btn btn-primary">
          Filter
        </button>
        {search.metric && (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setMetric("");
              onSearch({});
            }}
          >
            Clear
          </button>
        )}
      </form>

      {parkedId !== null && (
        <ComputationVerifyParkedBanner approvalId={parkedId} onDismiss={() => setParkedId(null)} />
      )}

      {notice && (
        <p role="status" className="my-3 text-sm text-ok">
          {notice}
        </p>
      )}

      {actionError && (
        <p role="alert" className="my-3 text-sm text-danger">
          {actionError}
        </p>
      )}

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
          Loading computations…
        </p>
      ) : !list.isError && list.data ? (
        cards.length === 0 ? (
          <p className="my-4 text-sm text-muted">No computations recorded yet.</p>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {cards.map((c) => (
              <ComputationCardItem
                key={c.id}
                card={c}
                busy={busyId === c.id && verify.isPending}
                disabled={verify.isPending}
                onVerify={() => verify.mutate(c.id)}
              />
            ))}
          </div>
        )
      ) : null}
    </>
  );
}

function ComputationCardItem({
  card: c,
  busy,
  disabled,
  onVerify,
}: {
  card: ComputationCard;
  busy: boolean;
  disabled: boolean;
  onVerify: () => void;
}) {
  return (
    <article
      id={`comp-${c.id}`}
      aria-labelledby={`comp-${c.id}-h`}
      className="grid gap-2 rounded-lg border border-line bg-surface p-4 text-sm"
    >
      <h2 id={`comp-${c.id}-h`} className="text-base font-semibold">
        <Link to="/computations/$id" params={{ id: c.id }}>
          <code>{c.metric}</code>
        </Link>
      </h2>

      {c.status === "verified" ? (
        <>
          <p className="flex flex-wrap items-center gap-2 rounded-md border border-ok/40 bg-raised px-2.5 py-1.5">
            <Link to="/computations/$id" params={{ id: c.id }} className="chip chip-ok no-underline">
              Attested
            </Link>
            {c.short_version && <span className="font-mono text-xs">{c.short_version}</span>}
            {c.as_of && (
              <span className="text-xs text-muted">
                · <time dateTime={c.as_of}>{c.as_of}</time>
              </span>
            )}
          </p>
          {c.headline_value !== "" ? (
            <p className="text-lg font-semibold">
              <strong>{c.headline_value}</strong>
            </p>
          ) : c.value_load_error ? (
            <p className="text-xs text-muted">
              Value could not be loaded ({c.value_load_error}).
            </p>
          ) : null}
        </>
      ) : c.status === "stale" ? (
        <>
          <p
            role="status"
            className="flex flex-wrap items-center gap-2 rounded-md border border-warn/60 bg-raised px-2.5 py-1.5"
          >
            <Link
              to="/computations/$id"
              params={{ id: c.id }}
              className="chip chip-warn no-underline"
            >
              Stale definition
            </Link>
            {c.stale_after && (
              <span className="text-xs text-muted">
                past <time dateTime={c.stale_after}>{c.stale_after}</time>
              </span>
            )}
          </p>
          {c.warning && <p className="text-xs text-muted">{c.warning}</p>}
          {c.headline_value !== "" ? (
            <p className="opacity-70">
              <strong className="text-lg">{c.headline_value}</strong>{" "}
              <span className="text-xs text-muted">(stale — re-verify before acting)</span>
            </p>
          ) : c.value_load_error ? (
            <p className="text-xs text-muted">
              Value could not be loaded ({c.value_load_error}).
            </p>
          ) : null}
          <div>
            <button type="button" className="btn" disabled={disabled} onClick={onVerify}>
              {busy ? "Verifying…" : "Verify now"}
            </button>
          </div>
        </>
      ) : c.status === "pending" ? (
        <>
          <p
            role="status"
            className="flex flex-wrap items-center gap-2 rounded-md border border-warn/60 bg-raised px-2.5 py-1.5"
          >
            <span className="chip chip-warn">Unattested</span>
            <span className="text-muted opacity-75">Not yet attested</span>
          </p>
          <div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={disabled}
              onClick={onVerify}
            >
              {busy ? "Verifying…" : "Verify now"}
            </button>
          </div>
        </>
      ) : (
        <>
          <p
            role="alert"
            className="flex flex-wrap items-center gap-2 rounded-md border border-danger bg-raised px-2.5 py-1.5 text-danger"
          >
            <span className="chip chip-bad">
              Attestation failed{c.mismatch_code ? ` (${c.mismatch_code})` : ""}
            </span>
            <span>Value withheld because attestation failed.</span>
          </p>
          <p className="font-mono text-xs text-muted">
            receipt {c.receipt_ulid}
            {c.verdict_id ? ` · verdict ${c.verdict_id}` : ""}
          </p>
        </>
      )}

      <p className="text-xs text-muted">
        <span className="font-mono">{c.id}</span>
        {c.scope_mode ? ` · ${c.scope_mode}` : ""}
        {c.point_in_time ? ` · ${c.point_in_time}` : ""}
      </p>
    </article>
  );
}
