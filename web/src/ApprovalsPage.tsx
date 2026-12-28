import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { ApiError, ApprovalPending } from "./api";
import {
  type ApprovalAttestation,
  type ApprovalDecision,
  type ApprovalDisplay,
  type ApprovalEffect,
  type ApprovalListRow,
  approvalKeys,
  approvalsListQuery,
  formatCallerProvenance,
  formatTransport,
  pendingAttestationQuery,
  type ReusablePass,
  resolveApproval,
  revokeApprovalPass,
  verifyComputation,
} from "./approvals";
import { type LiveState, POLL_FALLBACK_MS, useNeedsYouLive } from "./live";
import { NeedsYouQueue } from "./NeedsYouQueue";
import { needsYouKey } from "./needsYou";
import { timeAgo } from "./time";

const PENDING_CAP = 100;

const LIVE_LABEL: Record<LiveState, string> = {
  connecting: "Connecting…",
  live: "Live",
  offline: "Not live. Reload to reconnect.",
  "signed-out": "Signed out",
};

export function LiveBanner({ live }: { live: LiveState }) {
  const next = encodeURIComponent(window.location.pathname + window.location.search);
  return (
    <div className="flex flex-wrap items-center gap-3 text-sm text-muted">
      <span
        role="status"
        className={live === "live" ? "text-ok" : live === "connecting" ? "" : "text-warn"}
      >
        {LIVE_LABEL[live]}
      </span>
      {live === "offline" && (
        <span className="text-xs text-muted">Polling for updates every 10s while disconnected.</span>
      )}
      {live === "signed-out" && <a href={`/login?next=${next}`}>Sign in</a>}
    </div>
  );
}

export function SecondApprovalCard({ approvalId, onDismiss }: { approvalId: number; onDismiss?: () => void }) {
  return (
    <section
      role="status"
      aria-label="Second approval required"
      className="my-4 rounded-lg border border-warn bg-surface p-4 text-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="font-semibold text-warn">Second approval required</p>
          <p className="mt-1 text-fg">
            This action was parked for another human approval: approval #{approvalId} is pending.{" "}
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

export function AttestationStrip({
  attestation,
  onVerify,
  verifying,
}: {
  attestation: ApprovalAttestation | null | undefined;
  onVerify?: (id: string) => void;
  verifying?: boolean;
}) {
  if (!attestation) return null;

  if (attestation.status === "verified" && attestation.headline_value) {
    return (
      <p className="my-2 flex flex-wrap items-center gap-2 rounded-md border border-line bg-surface px-3 py-2 text-sm">
        <Link
          to="/computations/$id"
          params={{ id: attestation.id }}
          className="font-medium text-ok"
        >
          Attested
        </Link>
        <span>
          <code>approval_queue_pending</code>: <strong>{attestation.headline_value}</strong>
        </span>
        {attestation.short_version && <span className="font-mono text-xs text-muted">· {attestation.short_version}</span>}
        {attestation.as_of && (
          <span className="text-xs text-muted">
            · <time dateTime={attestation.as_of}>{attestation.as_of}</time>
          </span>
        )}
      </p>
    );
  }

  if (attestation.status === "stale" && attestation.headline_value) {
    return (
      <p
        role="status"
        className="my-2 flex flex-wrap items-center gap-2 rounded-md border border-warn/60 bg-surface px-3 py-2 text-sm"
      >
        <Link
          to="/computations/$id"
          params={{ id: attestation.id }}
          className="font-medium text-warn"
        >
          Stale definition
        </Link>
        <span className="opacity-70">
          <code>approval_queue_pending</code>: <strong>{attestation.headline_value}</strong>
        </span>
        {attestation.as_of && (
          <span className="text-xs text-muted">
            · <time dateTime={attestation.as_of}>{attestation.as_of}</time>
          </span>
        )}
        {attestation.stale_after && (
          <span className="text-xs text-muted">
            · past <time dateTime={attestation.stale_after}>{attestation.stale_after}</time>
          </span>
        )}
        {attestation.warning && <span className="text-xs text-warn">· {attestation.warning}</span>}
      </p>
    );
  }

  if (attestation.status === "pending") {
    return (
      <div
        role="status"
        className="my-2 flex flex-wrap items-center gap-2 rounded-md border border-warn/60 bg-surface px-3 py-2 text-sm"
      >
        <Link
          to="/computations/$id"
          params={{ id: attestation.id }}
          className="font-medium text-warn"
        >
          Unattested
        </Link>
        <span className="text-muted">
          Latest <code>approval_queue_pending</code> computation is not yet attested
          {attestation.as_of ? (
            <>
              {" "}
              (<time dateTime={attestation.as_of}>{attestation.as_of}</time>)
            </>
          ) : null}
          ; figure withheld.
        </span>
        {onVerify && (
          <button
            type="button"
            className="btn ml-auto"
            disabled={verifying}
            onClick={() => onVerify(attestation.id)}
          >
            {verifying ? "Verifying…" : "Verify now"}
          </button>
        )}
      </div>
    );
  }

  if (attestation.status === "failed") {
    return (
      <p
        role="alert"
        className="my-2 flex flex-wrap items-center gap-2 rounded-md border border-danger bg-surface px-3 py-2 text-sm text-danger"
      >
        <Link
          to="/computations/$id"
          params={{ id: attestation.id }}
          className="font-medium text-danger"
        >
          Attestation failed{attestation.mismatch_code ? ` (${attestation.mismatch_code})` : ""}
        </Link>
        <span>
          Latest <code>approval_queue_pending</code> computation failed attestation
          {attestation.receipt_ulid ? (
            <>
              {" "}
              (receipt <span className="font-mono text-xs">{attestation.receipt_ulid}</span>
              {attestation.verdict_id ? (
                <>
                  , verdict <span className="font-mono text-xs">{attestation.verdict_id}</span>
                </>
              ) : null}
              )
            </>
          ) : null}
          ; failed figure withheld.
        </span>
      </p>
    );
  }

  return (
    <p
      role="status"
      className="my-2 flex flex-wrap items-center gap-2 rounded-md border border-line bg-surface px-3 py-2 text-sm text-muted"
    >
      <Link to="/computations/$id" params={{ id: attestation.id }}>
        Attestation unavailable
      </Link>
      <span>
        Latest <code>approval_queue_pending</code> receipt value is unavailable
        {attestation.as_of ? (
          <>
            {" "}
            (<time dateTime={attestation.as_of}>{attestation.as_of}</time>)
          </>
        ) : null}
        .
      </span>
    </p>
  );
}

/** Beside a pending approval: what it would change now, and what the agent that asked says it is doing. */
export function ApprovalContext({ display }: { display: ApprovalDisplay | null | undefined }) {
  const effect = display?.effect;
  const asks = display?.requester;
  if (!effect && !asks) return null;
  const sessions = asks?.sessions ?? [];
  const live = asks?.live_sessions ?? sessions.length;
  return (
    <div className="my-2 grid gap-2 text-sm">
      {effect && <Effect effect={effect} />}
      {asks && (
        <div>
          <p className="m-0 text-muted">
            {asks.error
              ? "What the requester is doing could not be read."
              : live === 0
                ? "The requester has no live session, so what it is doing is not known."
                : `What the requester says it is doing (its own words, not checked)${
                    live > 1 ? `. It has ${live} live sessions; which one asked is not recorded` : ""
                  }:`}
          </p>
          {sessions.length > 0 && (
            <ul className="m-0 mt-1 list-disc pl-5">
              {sessions.map((s) => (
                <li key={s.session_id}>
                  {s.doing ? (
                    <bdi className="break-words">{s.doing}</bdi>
                  ) : (
                    <span className="text-muted">not said</span>
                  )}
                  {s.doing && s.doing_at && (
                    <time className="text-muted" dateTime={s.doing_at} title={s.doing_at}>
                      {" "}
                      (said {timeAgo(s.doing_at)})
                    </time>
                  )}
                  {typeof s.task_id === "number" && (
                    <>
                      {" · task "}
                      <Link to="/work" search={{ task: s.task_id }}>
                        #{s.task_id}
                      </Link>
                      {s.task_title && (
                        <>
                          {" "}
                          <bdi className="break-words">{s.task_title}</bdi>
                        </>
                      )}
                    </>
                  )}
                </li>
              ))}
            </ul>
          )}
          {live > sessions.length && sessions.length > 0 && (
            <p className="m-0 mt-1 text-muted">Showing the {sessions.length} seen last.</p>
          )}
        </div>
      )}
    </div>
  );
}

function Effect({ effect: e }: { effect: ApprovalEffect }) {
  if (e.error) return <p className="m-0 text-warn">What this would change could not be read.</p>;
  if (e.kind !== "task_delete") return null;
  if (!e.found) return <p className="m-0 text-warn">Would delete task #{e.task_id}: not found.</p>;
  const n = e.subtasks ?? 0;
  return (
    <p className="m-0">
      Would delete task{" "}
      <Link to="/work" search={{ task: Number(e.task_id) }}>
        #{e.task_id}
      </Link>{" "}
      <strong>
        <bdi className="break-words">{e.title}</bdi>
      </strong>{" "}
      ({e.status}){n > 0 ? ` and its ${n} ${n === 1 ? "subtask" : "subtasks"}` : ", which has no subtasks"}.
    </p>
  );
}

export function DiffBlock({ display }: { display: ApprovalDisplay | null | undefined }) {
  if (!display) return null;
  const hasDiff = typeof display.diff === "string" && display.diff.length > 0;
  const hasNote = typeof display.note === "string" && display.note.length > 0;
  if (!hasDiff && !hasNote) return null;
  const added = display.lines_added ?? 0;
  const removed = display.lines_removed ?? 0;
  return (
    <div className="my-2">
      {hasDiff && (
        <details open className="rounded-md border border-line bg-raised p-2">
          <summary className="cursor-pointer text-sm font-medium">
            Change (+{added} −{removed} lines)
          </summary>
          <pre className="mt-2 overflow-x-auto font-mono text-xs whitespace-pre">{display.diff}</pre>
        </details>
      )}
      {hasNote && <p className="mt-1 text-sm text-muted">Change: {display.note}</p>}
    </div>
  );
}

export function AuthOrFetchError({ error, onRetry }: { error: Error; onRetry: () => void }) {
  const next = encodeURIComponent(window.location.pathname + window.location.search);
  if (error instanceof ApiError && error.status === 401) {
    return (
      <section role="alert" className="my-4 rounded-lg border border-warn bg-surface p-4 text-sm">
        <p className="font-semibold text-warn">Sign in required</p>
        <p className="mt-1 text-muted">{error.message}</p>
        <p className="mt-2">
          <a href={`/login?next=${next}`} className="btn btn-primary no-underline">
            Sign in
          </a>
        </p>
      </section>
    );
  }
  return (
    <p role="alert" className="my-4 text-sm text-danger">
      Could not load approvals: {error.message}{" "}
      <button type="button" className="btn ml-2" onClick={onRetry}>
        Try again
      </button>
    </p>
  );
}

export function ApprovalsPage() {
  const queryClient = useQueryClient();
  const live = useNeedsYouLive(queryClient);
  const pollMs = live === "offline" ? POLL_FALLBACK_MS : false;

  const list = useQuery(approvalsListQuery(pollMs));
  const attestation = useQuery(pendingAttestationQuery(pollMs));

  const [reasons, setReasons] = useState<Record<number, string>>({});
  const [notice, setNotice] = useState<string | null>(null);
  const [parkedId, setParkedId] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyApprovalId, setBusyApprovalId] = useState<number | null>(null);
  const [busyPassId, setBusyPassId] = useState<number | null>(null);

  const resolve = useMutation({
    mutationFn: (vars: { id: number; decision: ApprovalDecision; reason?: string }) => resolveApproval(vars),
    onMutate: (vars) => {
      setNotice(null);
      setParkedId(null);
      setActionError(null);
      setBusyApprovalId(vars.id);
    },
    onSuccess: (_data, vars) => {
      const verb = vars.decision === "approve" ? "Approved" : vars.decision === "deny" ? "Denied" : "Revoked";
      setNotice(`${verb} approval #${vars.id}.`);
      setReasons((prev) => {
        const next = { ...prev };
        delete next[vars.id];
        return next;
      });
      return queryClient.invalidateQueries({ queryKey: approvalKeys.all });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParkedId(err.approvalId);
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    onSettled: () => setBusyApprovalId(null),
  });

  const revokePass = useMutation({
    mutationFn: (vars: { id: number; reason?: string }) => revokeApprovalPass(vars),
    onMutate: (vars) => {
      setNotice(null);
      setParkedId(null);
      setActionError(null);
      setBusyPassId(vars.id);
    },
    onSuccess: (_data, vars) => {
      setNotice(`Revoked reusable pass #${vars.id}.`);
      return queryClient.invalidateQueries({ queryKey: approvalKeys.all });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParkedId(err.approvalId);
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    onSettled: () => setBusyPassId(null),
  });

  const verify = useMutation({
    mutationFn: (computationId: string) => verifyComputation(computationId),
    onMutate: () => {
      setNotice(null);
      setParkedId(null);
      setActionError(null);
    },
    onSuccess: (res) => {
      setNotice(
        res.status === "verified"
          ? "Computation attested: verdict verified."
          : "Computation attestation failed; value withheld.",
      );
      return queryClient.invalidateQueries({ queryKey: approvalKeys.attestation() });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParkedId(err.approvalId);
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
  });

  const data = list.data;
  const pending = data?.pending ?? [];
  const pendingCountLabel = pending.length >= PENDING_CAP ? `${pending.length}+` : String(pending.length);
  const livePasses = data?.approved_unconsumed ?? [];
  const reusablePasses = data?.reusable_passes ?? [];
  const expiredPasses = data?.expired_passes ?? [];
  const expiredTotal = data?.expired_passes_total ?? expiredPasses.length;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Needs you</h1>
          <LiveBanner live={live} />
        </div>
        <button
          type="button"
          className="btn"
          disabled={list.isFetching}
          onClick={() => {
            void list.refetch();
            void attestation.refetch();
            void queryClient.invalidateQueries({ queryKey: needsYouKey });
          }}
        >
          {list.isFetching ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      <NeedsYouQueue pollMs={pollMs} />

      {data && (
        <p className="mb-4 text-sm text-muted">
          Gated tools:{" "}
          {data.gated_tools.length === 0
            ? "none configured"
            : data.gated_tools.map((t, idx) => (
                <span key={t}>
                  <code>{t}</code>
                  {idx < data.gated_tools.length - 1 ? ", " : ""}
                </span>
              ))}
          .
          {data.pass_ttl_hours !== null && (
            <> An approved pass lasts {data.pass_ttl_hours} hours and authorizes one identical call.</>
          )}
        </p>
      )}

      {parkedId !== null && <SecondApprovalCard approvalId={parkedId} onDismiss={() => setParkedId(null)} />}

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

      {list.isError && <AuthOrFetchError error={list.error} onRetry={() => void list.refetch()} />}

      {list.isPending ? (
        <p role="status">Loading approvals…</p>
      ) : !list.isError && data ? (
        <div className="grid gap-6">
          <section aria-labelledby="pending-h">
            <h2 id="pending-h" className="text-lg font-semibold">
              Pending approvals ({pendingCountLabel})
            </h2>
            <AttestationStrip
              attestation={attestation.data}
              onVerify={(id) => verify.mutate(id)}
              verifying={verify.isPending}
            />
            {pending.length === 0 ? (
              <p className="mt-2 text-sm text-muted">Nothing is waiting for a decision.</p>
            ) : (
              <div className="mt-3 grid gap-3">
                {pending.map((a) => (
                  <PendingCard
                    key={a.id}
                    approval={a}
                    reason={reasons[a.id] ?? ""}
                    onReason={(v) => setReasons((prev) => ({ ...prev, [a.id]: v }))}
                    busy={busyApprovalId === a.id && resolve.isPending}
                    disabled={resolve.isPending}
                    onDeny={() => resolve.mutate({ id: a.id, decision: "deny", reason: reasons[a.id] })}
                  />
                ))}
              </div>
            )}
          </section>

          <section aria-labelledby="live-h">
            <h2 id="live-h" className="text-lg font-semibold">
              Live passes ({livePasses.length})
            </h2>
            {livePasses.length === 0 ? (
              <p className="mt-2 text-sm text-muted">No approved pass is waiting to be used.</p>
            ) : (
              <div className="mt-2 overflow-x-auto rounded-lg border border-line bg-surface">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="px-3 py-2 font-medium">Id</th>
                      <th scope="col" className="px-3 py-2 font-medium">Tool</th>
                      <th scope="col" className="px-3 py-2 font-medium">Requester</th>
                      <th scope="col" className="px-3 py-2 font-medium">Approved by</th>
                      <th scope="col" className="px-3 py-2 font-medium">Via</th>
                      <th scope="col" className="px-3 py-2 font-medium">Approved at</th>
                      <th scope="col" className="px-3 py-2 font-medium">Expires</th>
                      <th scope="col" className="px-3 py-2 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {livePasses.map((a) => (
                      <tr key={a.id} className="border-b border-line last:border-b-0 hover:bg-hover">
                        <td className="px-3 py-2">
                          <Link to="/approvals/$id" params={{ id: String(a.id) }}>
                            #{a.id}
                          </Link>
                        </td>
                        <td className="px-3 py-2"><code>{a.tool}</code></td>
                        <td className="px-3 py-2">{a.requested_by ?? "—"}</td>
                        <td className="px-3 py-2">{a.resolved_by ?? "—"}</td>
                        <td className="px-3 py-2">{formatTransport(a.resolved_transport)}</td>
                        <td className="px-3 py-2 text-muted" title={a.resolved_at ?? undefined}>
                          {a.resolved_at ? timeAgo(a.resolved_at) : "—"}
                        </td>
                        <td className="px-3 py-2 text-muted" title={a.expires_at ?? undefined}>
                          {a.expires_at ?? "—"}
                        </td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            className="btn border-danger text-danger"
                            disabled={resolve.isPending}
                            aria-label={`Revoke approval #${a.id}`}
                            onClick={() => resolve.mutate({ id: a.id, decision: "revoke" })}
                          >
                            {busyApprovalId === a.id && resolve.isPending ? "Revoking…" : "Revoke"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section aria-labelledby="reusable-h">
            <h2 id="reusable-h" className="text-lg font-semibold">
              Active reusable passes ({reusablePasses.length})
            </h2>
            {reusablePasses.length === 0 ? (
              <p className="mt-2 text-sm text-muted">No reusable pass is active.</p>
            ) : (
              <ReusablePassTable
                passes={reusablePasses}
                busyPassId={busyPassId}
                isPending={revokePass.isPending}
                onRevoke={(id) => revokePass.mutate({ id })}
              />
            )}
          </section>

          <section aria-labelledby="expired-h">
            <h2 id="expired-h" className="text-lg font-semibold">
              Expired passes ({expiredTotal})
            </h2>
            {expiredPasses.length === 0 ? (
              <p className="mt-2 text-sm text-muted">None.</p>
            ) : (
              <details className="mt-2 rounded-lg border border-line bg-surface p-3">
                <summary className="cursor-pointer text-sm text-muted">
                  Show expired passes (they authorize nothing)
                  {data.expired_passes_truncated
                    ? ` — showing newest ${expiredPasses.length} of ${expiredTotal}`
                    : ""}
                </summary>
                <div className="mt-2 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-line text-muted">
                        <th scope="col" className="px-3 py-2 font-medium">Id</th>
                        <th scope="col" className="px-3 py-2 font-medium">Tool</th>
                        <th scope="col" className="px-3 py-2 font-medium">Requester</th>
                        <th scope="col" className="px-3 py-2 font-medium">Approved by</th>
                        <th scope="col" className="px-3 py-2 font-medium">Via</th>
                        <th scope="col" className="px-3 py-2 font-medium">Expired</th>
                      </tr>
                    </thead>
                    <tbody>
                      {expiredPasses.map((a) => (
                        <tr key={a.id} className="border-b border-line last:border-b-0">
                          <td className="px-3 py-2">
                            <Link to="/approvals/$id" params={{ id: String(a.id) }}>
                              #{a.id}
                            </Link>
                          </td>
                          <td className="px-3 py-2"><code>{a.tool}</code></td>
                          <td className="px-3 py-2">{a.requested_by ?? "—"}</td>
                          <td className="px-3 py-2">{a.resolved_by ?? "—"}</td>
                          <td className="px-3 py-2">{formatTransport(a.resolved_transport)}</td>
                          <td className="px-3 py-2 text-muted">{a.expires_at ?? "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            )}
          </section>
        </div>
      ) : null}
    </>
  );
}

function PendingCard({
  approval: a,
  reason,
  onReason,
  busy,
  disabled,
  onDeny,
}: {
  approval: ApprovalListRow;
  reason: string;
  onReason: (v: string) => void;
  busy: boolean;
  disabled: boolean;
  onDeny: () => void;
}) {
  return (
    <article
      id={`approval-${a.id}`}
      aria-labelledby={`approval-${a.id}-h`}
      className="rounded-lg border border-line bg-surface p-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id={`approval-${a.id}-h`} className="text-base font-semibold">
          <Link to="/approvals/$id" params={{ id: String(a.id) }}>
            #{a.id}
          </Link>{" "}
          <code>{a.tool}</code>
        </h3>
      </div>
      <p className="mt-1 text-sm text-muted">
        Requested by <strong className="text-fg">{a.requested_by ?? "unknown"}</strong>{" "}
        <time dateTime={a.created_at} title={a.created_at}>
          {timeAgo(a.created_at)}
        </time>
      </p>
      <p className="mt-1 text-sm text-muted">
        Client-asserted (unverified): <code>{formatCallerProvenance(a.caller_provenance)}</code>
      </p>
      <ApprovalContext display={a.display} />
      <DiffBlock display={a.display} />
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <label className="flex flex-1 items-center gap-2 text-sm text-muted">
          <span className="sr-only">Reason for denying approval #{a.id}</span>
          <input
            type="text"
            className="field w-full min-w-48"
            maxLength={500}
            placeholder="Reason (optional)"
            aria-label={`Reason for approval #${a.id}`}
            value={reason}
            onChange={(e) => onReason(e.target.value)}
          />
        </label>
        <Link
          to="/approvals/$id"
          params={{ id: String(a.id) }}
          className="btn btn-primary no-underline"
          aria-label={`Review #${a.id}`}
        >
          Review
        </Link>
        <button
          type="button"
          className="btn border-danger text-danger"
          disabled={disabled}
          aria-label={`Deny #${a.id}`}
          onClick={onDeny}
        >
          {busy ? "Working…" : "Deny"}
        </button>
      </div>
    </article>
  );
}

function ReusablePassTable({
  passes,
  busyPassId,
  isPending,
  onRevoke,
}: {
  passes: ReusablePass[];
  busyPassId: number | null;
  isPending: boolean;
  onRevoke: (id: number) => void;
}) {
  return (
    <div className="mt-2 overflow-x-auto rounded-lg border border-line bg-surface">
      <table className="w-full border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-line text-muted">
            <th scope="col" className="px-3 py-2 font-medium">Id</th>
            <th scope="col" className="px-3 py-2 font-medium">Tool</th>
            <th scope="col" className="px-3 py-2 font-medium">Scope</th>
            <th scope="col" className="px-3 py-2 font-medium">Requester</th>
            <th scope="col" className="px-3 py-2 font-medium">Uses</th>
            <th scope="col" className="px-3 py-2 font-medium">Approved by</th>
            <th scope="col" className="px-3 py-2 font-medium">Via</th>
            <th scope="col" className="px-3 py-2 font-medium">Expires</th>
            <th scope="col" className="px-3 py-2 text-right font-medium">Action</th>
          </tr>
        </thead>
        <tbody>
          {passes.map((p) => (
            <tr key={p.id} id={`reusable-pass-${p.id}`} className="border-b border-line last:border-b-0 hover:bg-hover">
              <td className="px-3 py-2">
                #{p.id} (
                <Link to="/approvals/$id" params={{ id: String(p.source_approval_id) }}>
                  #{p.source_approval_id}
                </Link>
                )
              </td>
              <td className="px-3 py-2"><code>{p.tool}</code></td>
              <td className="px-3 py-2"><code>{p.scope_kind}</code></td>
              <td className="px-3 py-2">{p.requester_label}</td>
              <td className="px-3 py-2">{p.use_count} / {p.max_uses}</td>
              <td className="px-3 py-2">{p.approved_by}</td>
              <td className="px-3 py-2">{formatTransport(p.approved_transport)}</td>
              <td className="px-3 py-2 text-muted">{p.expires_at}</td>
              <td className="px-3 py-2 text-right">
                <button
                  type="button"
                  className="btn border-danger text-danger"
                  disabled={isPending}
                  aria-label={`Revoke reusable pass #${p.id}`}
                  onClick={() => onRevoke(p.id)}
                >
                  {busyPassId === p.id && isPending ? "Revoking…" : "Revoke"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
