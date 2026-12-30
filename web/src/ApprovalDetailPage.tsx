import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { ApiError, ApprovalPending } from "./api";
import {
  type ApprovalDecision,
  approvalDetailQuery,
  approvalKeys,
  formatCallerProvenance,
  formatTransport,
  resolveApproval,
} from "./approvals";
import {
  ApprovalContext,
  AttestationStrip,
  AuthOrFetchError,
  DiffBlock,
  LiveBanner,
  SecondApprovalCard,
} from "./ApprovalsPage";
import { DispatchPreview } from "./DispatchPreview";
import { POLL_FALLBACK_MS, useApprovalsLive } from "./live";
import { timeAgo } from "./time";

export function ApprovalDetailPage({ id }: { id: string }) {
  return <ApprovalDetailBody key={id} id={id} />;
}

function ApprovalDetailBody({ id }: { id: string }) {
  const numericId = Number(id);
  const validId = Number.isSafeInteger(numericId) && numericId > 0;

  const queryClient = useQueryClient();
  const live = useApprovalsLive(queryClient);
  const pollMs = live === "offline" ? POLL_FALLBACK_MS : false;

  const detail = useQuery({
    ...approvalDetailQuery(validId ? numericId : 0, pollMs),
    enabled: validId,
  });

  const [reason, setReason] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [parkedId, setParkedId] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const resolve = useMutation({
    mutationFn: (vars: { decision: ApprovalDecision; reason?: string }) =>
      resolveApproval({ id: numericId, decision: vars.decision, reason: vars.reason }),
    onMutate: () => {
      setNotice(null);
      setParkedId(null);
      setActionError(null);
    },
    onSuccess: (_data, vars) => {
      const verb = vars.decision === "approve" ? "Approved" : vars.decision === "deny" ? "Denied" : "Revoked";
      setNotice(`${verb} approval #${numericId}.`);
      setReason("");
      return queryClient.invalidateQueries({ queryKey: approvalKeys.all });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParkedId(err.approvalId);
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
  });

  if (!validId) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/approvals">← Back to Approvals</Link>
        </p>
        <p role="alert" className="text-sm text-danger">
          Invalid approval id: {id}
        </p>
      </>
    );
  }

  const a = detail.data;
  const effectiveStatus = a?.pass?.state === "expired" ? "expired" : a?.status;
  const isNotFound = detail.error instanceof ApiError && detail.error.status === 404;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/approvals" className="text-sm">
          ← Back to Approvals
        </Link>
        <LiveBanner live={live} />
      </div>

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

      {detail.isError &&
        (isNotFound ? (
          <p role="alert" className="my-4 text-sm text-muted">
            Approval #{numericId} was not found.
          </p>
        ) : (
          <AuthOrFetchError error={detail.error} onRetry={() => void detail.refetch()} />
        ))}

      {detail.isPending ? (
        <p role="status">Loading approval #{numericId}…</p>
      ) : a ? (
        <article className="grid gap-4 rounded-lg border border-line bg-surface p-5">
          <div>
            <h1 className="text-2xl font-semibold">
              #{a.id} <code>{a.tool}</code>
            </h1>
            <p className="mt-1 text-sm text-muted">
              Status <strong className="text-fg">{effectiveStatus}</strong>. Requested by{" "}
              <strong className="text-fg">{a.requested_by ?? "unknown"}</strong>{" "}
              <time dateTime={a.created_at} title={a.created_at}>
                {timeAgo(a.created_at)}
              </time>
            </p>
          </div>

          {a.attestation && <AttestationStrip attestation={a.attestation} />}

          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm [&_dt]:text-muted">
            <dt>Client-asserted (unverified)</dt>
            <dd>
              <code>{formatCallerProvenance(a.caller_provenance)}</code>
            </dd>
            {a.gate && (
              <>
                <dt>Gate</dt>
                <dd>{a.gate.label}</dd>
              </>
            )}
            {a.run_id && (
              <>
                <dt>Run</dt>
                <dd className="font-mono text-xs">{a.run_id}</dd>
              </>
            )}
            {a.resolved_by && (
              <>
                <dt>Decided by</dt>
                <dd>
                  <strong>{a.resolved_by}</strong> via {formatTransport(a.resolved_transport)}
                  {a.resolved_at ? (
                    <>
                      {" "}
                      at <time dateTime={a.resolved_at}>{a.resolved_at}</time>
                    </>
                  ) : null}
                </dd>
              </>
            )}
            {a.reason && (
              <>
                <dt>Reason</dt>
                <dd>{a.reason}</dd>
              </>
            )}
            {a.pass && a.pass.state !== "none" && (
              <>
                <dt>Pass</dt>
                <dd>
                  {a.pass.state}
                  {a.pass.expires_at ? (
                    <>
                      {" "}
                      · expires <time dateTime={a.pass.expires_at}>{a.pass.expires_at}</time>
                    </>
                  ) : null}
                </dd>
              </>
            )}
            {a.pr_url && (
              <>
                <dt>PR</dt>
                <dd className="wrap-anywhere">{a.pr_url}</dd>
              </>
            )}
            {a.commit_sha && (
              <>
                <dt>Commit</dt>
                <dd className="font-mono text-xs">{a.commit_sha}</dd>
              </>
            )}
          </dl>

          <DispatchPreview approval={a} />
          <ApprovalContext display={a.display} />
          <DiffBlock display={a.display} />

          <details open className="rounded-md border border-line bg-raised p-3">
            <summary className="cursor-pointer text-sm font-medium">Arguments</summary>
            <pre className="mt-2 overflow-x-auto font-mono text-xs whitespace-pre-wrap wrap-anywhere">
              {JSON.stringify(a.payload ?? null, null, 2)}
            </pre>
          </details>

          {effectiveStatus === "pending" && (
            <div className="border-t border-line pt-4">
              {a.payload_complete === false && (
                <div
                  role="alert"
                  className="mb-3 rounded-md border border-warn bg-raised p-3 text-sm text-warn"
                >
                  <p className="font-medium">
                    Arguments are incomplete — Approve is hidden because not all arguments are shown.
                  </p>
                  {a.payload_omissions && a.payload_omissions.length > 0 && (
                    <p className="mt-1 text-xs">Omitted: {a.payload_omissions.join(", ")}</p>
                  )}
                </div>
              )}
              {a.approver?.may_approve === "no" && (
                <p className="mb-3 text-sm text-warn">{a.approver.reason}</p>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <label className="flex flex-1 items-center gap-2 text-sm text-muted">
                  Reason
                  <input
                    type="text"
                    className="field w-full min-w-48"
                    maxLength={500}
                    placeholder="Optional reason"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </label>
                {a.payload_complete !== false && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={resolve.isPending}
                    onClick={() => resolve.mutate({ decision: "approve", reason })}
                  >
                    {resolve.isPending ? "Working…" : "Approve"}
                  </button>
                )}
                <button
                  type="button"
                  className="btn border-danger text-danger"
                  disabled={resolve.isPending}
                  onClick={() => resolve.mutate({ decision: "deny", reason })}
                >
                  Deny
                </button>
              </div>
            </div>
          )}

          {effectiveStatus === "approved" && a.pass?.state === "live" && (
            <div className="border-t border-line pt-4">
              <button
                type="button"
                className="btn border-danger text-danger"
                disabled={resolve.isPending}
                onClick={() => resolve.mutate({ decision: "revoke" })}
              >
                {resolve.isPending ? "Revoking…" : "Revoke pass"}
              </button>
            </div>
          )}
        </article>
      ) : null}
    </>
  );
}
