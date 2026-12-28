import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { ApiError, ApprovalPending } from "./api";
import { approvalKeys } from "./approvals";
import {
  type ComputationDetail,
  computationDetailQuery,
  computationKeys,
  isAttestedDisplayStatus,
  verifyComputationAction,
} from "./computations";
import { ComputationVerifyParkedBanner } from "./ComputationsPage";
import { Problem } from "./Problem";

export function ComputationDetailPage({ id }: { id: string }) {
  const trimmed = id.trim();
  const validId = trimmed.length > 0;
  const queryClient = useQueryClient();

  const [notice, setNotice] = useState<string | null>(null);
  const [parkedId, setParkedId] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const detail = useQuery({
    ...computationDetailQuery(trimmed),
    enabled: validId,
  });

  const verify = useMutation({
    mutationFn: () => verifyComputationAction(trimmed),
    onMutate: () => {
      setNotice(null);
      setParkedId(null);
      setActionError(null);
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
  });

  if (!validId) {
    return (
      <>
        <p className="mb-3 text-sm">
          <Link to="/computations">← Computations</Link>
        </p>
        <h1 className="text-2xl font-semibold">Computation unavailable</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          Invalid computation id.
        </p>
      </>
    );
  }

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/computations" className="text-sm">
          ← Computations
        </Link>
        <div className="flex items-center gap-3">
          <a href={`/ui/computations/${encodeURIComponent(trimmed)}`} className="text-sm">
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

      {detail.isError && <ComputationError error={detail.error} />}

      {detail.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading computation <span className="font-mono">{trimmed}</span>…
        </p>
      ) : !detail.isError && detail.data ? (
        <DetailBody
          data={detail.data}
          verifying={verify.isPending}
          onVerify={() => verify.mutate()}
        />
      ) : null}
    </>
  );
}

function ComputationError({ error }: { error: Error }) {
  if (error instanceof ApiError && (error.status === 403 || error.status === 404)) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Computation unavailable</h1>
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
      <h1 className="text-2xl font-semibold">Computation unavailable</h1>
      <Problem error={error} />
    </>
  );
}

function DetailBody({
  data,
  verifying,
  onVerify,
}: {
  data: ComputationDetail;
  verifying: boolean;
  onVerify: () => void;
}) {
  const { card } = data;
  const showAttestedResult = isAttestedDisplayStatus(card.status);

  return (
    <div className="grid gap-4">
      <h1 className="text-2xl font-semibold">
        <code>{card.metric}</code>{" "}
        <span className="font-mono text-base font-normal text-muted">{card.id}</span>
      </h1>

      {card.status === "verified" ? (
        <p className="flex flex-wrap items-center gap-2 rounded-md border border-ok/40 bg-surface px-3 py-2 text-sm">
          <span className="chip chip-ok">Attested</span>
          {card.verdict_id && (
            <span>
              verdict <span className="font-mono text-xs">{card.verdict_id}</span>
            </span>
          )}
          {card.short_version && (
            <span>
              · version <span className="font-mono text-xs">{card.short_version}</span>
            </span>
          )}
          {card.as_of && (
            <span>
              · <time dateTime={card.as_of}>{card.as_of}</time>
            </span>
          )}
        </p>
      ) : card.status === "stale" ? (
        <p
          role="status"
          className="flex flex-wrap items-center gap-2 rounded-md border border-warn/60 bg-surface px-3 py-2 text-sm"
        >
          <span className="chip chip-warn">Stale definition</span>
          {card.stale_after && (
            <span>
              stale after <time dateTime={card.stale_after}>{card.stale_after}</time>
            </span>
          )}
          {card.warning && <span>· {card.warning}</span>}
        </p>
      ) : card.status === "pending" ? (
        <p
          role="status"
          className="flex flex-wrap items-center gap-2 rounded-md border border-warn/60 bg-surface px-3 py-2 text-sm"
        >
          <span className="chip chip-warn">Unattested</span>
          <span>Not yet attested — headline value withheld until verified.</span>
        </p>
      ) : (
        <p
          role="alert"
          className="flex flex-wrap items-center gap-2 rounded-md border border-danger bg-surface px-3 py-2 text-sm text-danger"
        >
          <span className="chip chip-bad">
            Attestation failed{card.mismatch_code ? ` (${card.mismatch_code})` : ""}
          </span>
          <span>
            Value refused: receipt <span className="font-mono text-xs">{card.receipt_ulid}</span>
            {card.verdict_id ? (
              <>
                {" "}
                · verdict <span className="font-mono text-xs">{card.verdict_id}</span>
              </>
            ) : null}
            .
          </span>
        </p>
      )}

      <div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={verifying}
          onClick={onVerify}
        >
          {verifying ? "Verifying…" : "Verify now"}
        </button>
      </div>

      {showAttestedResult && (
        <section
          aria-labelledby="result-h"
          className="rounded-lg border border-line bg-surface p-4"
        >
          <h2 id="result-h" className="text-lg font-semibold">
            Attested result{" "}
            {card.status === "stale" && <span className="chip chip-warn">Stale</span>}
          </h2>
          {card.headline_value !== "" && (
            <p className={`mt-2 ${card.status === "stale" ? "opacity-70" : ""}`}>
              <strong className="text-lg">{card.headline_value}</strong>
              {card.status === "stale" && (
                <span className="ml-2 text-xs text-muted">(stale — re-verify before acting)</span>
              )}
            </p>
          )}
          <pre className="mt-3 overflow-x-auto rounded border border-line bg-raised p-3 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
            {data.rows_pretty}
          </pre>
        </section>
      )}

      <section aria-labelledby="meta-h" className="rounded-lg border border-line bg-surface p-4">
        <h2 id="meta-h" className="mb-3 text-lg font-semibold">
          Receipt
        </h2>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm [&_dt]:text-muted">
          <dt>Computation ID</dt>
          <dd className="font-mono text-xs">{card.id}</dd>
          <dt>Receipt ULID</dt>
          <dd className="font-mono text-xs">{card.receipt_ulid}</dd>
          <dt>Semantic model</dt>
          <dd>{card.semantic_model}</dd>
          <dt>Model version</dt>
          <dd className="font-mono text-xs">{data.semantic_model_version}</dd>
          <dt>Computation SHA-256</dt>
          <dd className="font-mono text-xs wrap-anywhere">{data.computation_sha256}</dd>
          <dt>Compiled SQL SHA-256</dt>
          <dd className="font-mono text-xs wrap-anywhere">{data.compiled_sql_sha256}</dd>
          <dt>Params digest</dt>
          <dd className="font-mono text-xs wrap-anywhere">{data.params_digest}</dd>
          <dt>Result commitment</dt>
          <dd className="font-mono text-xs wrap-anywhere">{data.result_commitment}</dd>
          <dt>As of</dt>
          <dd>
            <time dateTime={card.as_of || undefined}>{card.as_of}</time>
          </dd>
          <dt>Created</dt>
          <dd>
            <time dateTime={data.created_at || undefined}>{data.created_at}</time>
          </dd>
          <dt>Scope</dt>
          <dd>
            {card.scope_mode}
            {card.point_in_time ? ` (${card.point_in_time})` : ""}
          </dd>
          <dt>Watermark</dt>
          <dd>
            <pre className="overflow-x-auto rounded border border-line bg-raised p-2 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
              {data.watermark}
            </pre>
          </dd>
        </dl>
      </section>

      <section aria-labelledby="verdicts-h">
        <h2 id="verdicts-h" className="mb-2 text-lg font-semibold">
          Verdicts <span className="chip">{data.verdicts.length}</span>
        </h2>
        {data.verdicts.length === 0 ? (
          <p className="text-sm text-muted">No verdicts recorded yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-line bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-line text-muted">
                  <th scope="col" className="px-3 py-2 font-medium">Verdict ID</th>
                  <th scope="col" className="px-3 py-2 font-medium">Status</th>
                  <th scope="col" className="px-3 py-2 font-medium">Mismatch</th>
                  <th scope="col" className="px-3 py-2 font-medium">Attested at</th>
                  <th scope="col" className="px-3 py-2 font-medium">Attester</th>
                </tr>
              </thead>
              <tbody>
                {data.verdicts.map((v, idx) => (
                  <tr
                    key={`${v.verdict_id}-${idx}`}
                    className="border-b border-line last:border-b-0 hover:bg-hover"
                  >
                    <td className="px-3 py-2 font-mono text-xs">{v.verdict_id}</td>
                    <td className="px-3 py-2">
                      <span className={`chip ${v.status === "verified" ? "chip-ok" : "chip-bad"}`}>
                        {v.status}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">{v.mismatch_code}</td>
                    <td className="px-3 py-2">
                      <time dateTime={v.attested_at || undefined}>{v.attested_at}</time>
                    </td>
                    <td className="px-3 py-2">{v.attester_version}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
