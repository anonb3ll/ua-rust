import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { ApprovalPending } from "./api";
import {
  KG_REVIEW_UNTRUSTED_BANNER,
  kgKeys,
  kgNodeKeys,
  kgReviewQuery,
  kgReviewReasonsKey,
  mergeKgEntitiesAction,
  mergeTargetLabels,
  publishKgOntologyAction,
  reviewKgFactAction,
} from "./kg";
import { KgEntityLink, KgSubnav, KgTargetLink } from "./KgSvg";

function KgApprovalParkedBanner({
  approvalId,
  actionLabel,
  onDismiss,
}: {
  approvalId: number;
  actionLabel: string;
  onDismiss: () => void;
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
            {actionLabel} was parked for human approval: approval #{approvalId} is pending.{" "}
            <Link to="/approvals/$id" params={{ id: String(approvalId) }}>
              Open approval #{approvalId}
            </Link>
          </p>
        </div>
        <button type="button" className="btn" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
    </section>
  );
}

export function KgReviewPage() {
  const queryClient = useQueryClient();
  const reasonsQuery = useQuery<Record<string, string>>({
    queryKey: kgReviewReasonsKey,
    queryFn: () => ({}),
    initialData: () => queryClient.getQueryData<Record<string, string>>(kgReviewReasonsKey) ?? {},
    enabled: false,
    staleTime: Infinity,
    gcTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnMount: false,
    refetchOnReconnect: false,
  });
  const [reasons, setReasonsState] = useState<Record<string, string>>(
    () => queryClient.getQueryData<Record<string, string>>(kgReviewReasonsKey) ?? {},
  );
  const [notice, setNotice] = useState<string | null>(null);
  const [parked, setParked] = useState<{ id: number; actionLabel: string } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  useEffect(() => {
    setReasonsState(reasonsQuery.data);
  }, [reasonsQuery.data]);

  function updateReasons(updater: (prev: Record<string, string>) => Record<string, string>) {
    const next = updater(
      queryClient.getQueryData<Record<string, string>>(kgReviewReasonsKey) ?? {},
    );
    queryClient.setQueryData<Record<string, string>>(kgReviewReasonsKey, next);
    setReasonsState(next);
  }

  function setReason(factId: string, value: string) {
    updateReasons((prev) => {
      const next = { ...prev };
      if (value) {
        next[factId] = value;
      } else {
        delete next[factId];
      }
      return next;
    });
  }

  const reviewQuery = useQuery(kgReviewQuery());

  const factMutation = useMutation({
    mutationFn: (vars: { factId: string; decision: "accept" | "reject"; reason?: string }) =>
      reviewKgFactAction({
        fact_id: vars.factId,
        decision: vars.decision,
        reason: vars.reason,
      }),
    onMutate: (vars) => {
      setNotice(null);
      setParked(null);
      setActionError(null);
      setBusyKey(`fact:${vars.factId}:${vars.decision}`);
    },
    onSuccess: (_res, vars) => {
      setNotice(vars.decision === "accept" ? "Fact accepted." : "Fact rejected.");
      updateReasons((prev) => {
        if (!(vars.factId in prev)) return prev;
        const next = { ...prev };
        delete next[vars.factId];
        return next;
      });
      void queryClient.invalidateQueries({ queryKey: kgKeys.all });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParked({ id: err.approvalId, actionLabel: "Fact review" });
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    onSettled: () => setBusyKey(null),
  });

  const mergeMutation = useMutation({
    mutationFn: (vars: { edgeId: string; survivor: string; merged: string }) =>
      mergeKgEntitiesAction({ survivor: vars.survivor, merged: vars.merged }),
    onMutate: (vars) => {
      setNotice(null);
      setParked(null);
      setActionError(null);
      setBusyKey(`merge:${vars.edgeId}:${vars.survivor}`);
    },
    onSuccess: () => {
      setNotice("Entities merged.");
      void queryClient.invalidateQueries({ queryKey: kgKeys.all });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParked({ id: err.approvalId, actionLabel: "Entity merge" });
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    onSettled: () => setBusyKey(null),
  });

  const publishMutation = useMutation({
    mutationFn: (vars: { kind: "class" | "predicate"; name: string }) =>
      publishKgOntologyAction({ kind: vars.kind, name: vars.name }),
    onMutate: (vars) => {
      setNotice(null);
      setParked(null);
      setActionError(null);
      setBusyKey(`publish:${vars.kind}:${vars.name}`);
    },
    onSuccess: (_res, vars) => {
      setNotice(`Ontology ${vars.kind} "${vars.name}" published.`);
      void queryClient.invalidateQueries({ queryKey: kgKeys.all });
    },
    onError: (err) => {
      if (err instanceof ApprovalPending) {
        setParked({ id: err.approvalId, actionLabel: "Ontology publication" });
      } else {
        setActionError(err instanceof Error ? err.message : String(err));
      }
    },
    onSettled: () => setBusyKey(null),
  });

  const anyMutating =
    factMutation.isPending || mergeMutation.isPending || publishMutation.isPending;

  return (
    <>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Knowledge Review Queue</h1>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/kg/review" className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={reviewQuery.isFetching}
            onClick={() => {
              queryClient.removeQueries({ queryKey: kgNodeKeys.all });
              void reviewQuery.refetch();
            }}
          >
            {reviewQuery.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <KgSubnav current="review" />

      <p className="mb-4 text-sm text-muted">{KG_REVIEW_UNTRUSTED_BANNER}</p>

      {parked && (
        <KgApprovalParkedBanner
          approvalId={parked.id}
          actionLabel={parked.actionLabel}
          onDismiss={() => setParked(null)}
        />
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

      {reviewQuery.isError && (
        <p role="alert" className="my-4 text-sm text-danger">
          {reviewQuery.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void reviewQuery.refetch()}>
            Try again
          </button>
        </p>
      )}

      {reviewQuery.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading review queue…
        </p>
      ) : !reviewQuery.isError && reviewQuery.data ? (
        <div className="grid gap-5">
          {!reviewQuery.data.queue.ok ? (
            <section
              aria-labelledby="queue-err-h"
              className="rounded-lg border border-line bg-surface p-4"
            >
              <h2 id="queue-err-h" className="mb-2 text-lg font-semibold">
                Review queue
              </h2>
              <p role="alert" className="text-sm text-danger">
                {reviewQuery.data.queue.error.message}
              </p>
            </section>
          ) : (
            <>
              <section
                aria-labelledby="pf-h"
                className="rounded-lg border border-line bg-surface p-4"
              >
                <h2 id="pf-h" className="mb-3 text-lg font-semibold">
                  Proposed facts{" "}
                  <span className="chip">{reviewQuery.data.queue.data.proposed_facts_label}</span>
                </h2>
                {reviewQuery.data.queue.data.proposed_facts.length === 0 ? (
                  <p className="text-sm text-muted">No proposed facts waiting for review.</p>
                ) : (
                  <div className="grid gap-3">
                    {reviewQuery.data.queue.data.proposed_facts.map((f) => {
                      const reason = reasons[f.id] ?? "";
                      const accepting = busyKey === `fact:${f.id}:accept` && factMutation.isPending;
                      const rejecting = busyKey === `fact:${f.id}:reject` && factMutation.isPending;
                      return (
                        <article
                          key={f.id}
                          id={`fact-${f.id}`}
                          className="rounded-md border border-line bg-raised p-3 text-sm"
                        >
                          <h3 className="flex flex-wrap items-center gap-2 font-semibold">
                            <KgEntityLink id={f.subject_id} label={f.subject_label} />
                            <code>{f.predicate}</code>
                            {f.object_id ? (
                              <KgEntityLink id={f.object_id} label={f.object_label} />
                            ) : (
                              <code>{f.literal_value}</code>
                            )}
                            {f.kind && <span className="chip chip-warn">{f.kind}</span>}
                          </h3>
                          <p className="mt-1 text-xs text-muted">
                            Fact <code className="font-mono">{f.id}</code> · Confidence{" "}
                            {f.confidence} · World time{" "}
                            <span className="font-mono">{f.world_span}</span> · Asserted by{" "}
                            <strong>{f.asserted_by}</strong>
                          </p>
                          {f.sources.length > 0 && (
                            <div className="mt-2 grid gap-1 text-xs">
                              {f.sources.map((s, sIdx) => (
                                <div key={`${f.id}-src-${sIdx}`}>
                                  <KgTargetLink target={s.target}>{s.label}</KgTargetLink>{" "}
                                  <span className="text-muted">
                                    ({s.extractor}, conf {s.confidence})
                                  </span>
                                  {s.span && (
                                    <details className="mt-1">
                                      <summary className="cursor-pointer text-muted">Span</summary>
                                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded border border-line bg-surface p-2 font-mono text-xs">
                                        {s.span}
                                      </pre>
                                    </details>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                          <div className="mt-3 flex flex-wrap items-end gap-2">
                            <label className="grid gap-1 text-xs text-muted">
                              Reason
                              <input
                                type="text"
                                name="reason"
                                maxLength={500}
                                autoComplete="off"
                                className="field w-64"
                                value={reason}
                                onChange={(e) => setReason(f.id, e.target.value)}
                              />
                            </label>
                            <button
                              type="button"
                              className="btn btn-primary"
                              disabled={anyMutating}
                              onClick={() =>
                                factMutation.mutate({
                                  factId: f.id,
                                  decision: "accept",
                                  reason,
                                })
                              }
                            >
                              {accepting ? "Accepting…" : "Accept"}
                            </button>
                            <button
                              type="button"
                              className="btn border-danger text-danger"
                              disabled={anyMutating}
                              onClick={() =>
                                factMutation.mutate({
                                  factId: f.id,
                                  decision: "reject",
                                  reason,
                                })
                              }
                            >
                              {rejecting ? "Rejecting…" : "Reject"}
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>

              <section
                aria-labelledby="pm-h"
                className="rounded-lg border border-line bg-surface p-4"
              >
                <h2 id="pm-h" className="mb-3 text-lg font-semibold">
                  Proposed merges{" "}
                  <span className="chip">{reviewQuery.data.queue.data.proposed_merges_label}</span>
                </h2>
                {reviewQuery.data.queue.data.proposed_merges.length === 0 ? (
                  <p className="text-sm text-muted">
                    No proposed entity merges waiting for review.
                  </p>
                ) : (
                  <div className="grid gap-3">
                    {reviewQuery.data.queue.data.proposed_merges.map((m) => {
                      const mergingSrc =
                        busyKey === `merge:${m.edge_id}:${m.src_id}` && mergeMutation.isPending;
                      const mergingDst =
                        busyKey === `merge:${m.edge_id}:${m.dst_id}` && mergeMutation.isPending;
                      const [srcButtonLabel, dstButtonLabel] = mergeTargetLabels(m);
                      return (
                        <article
                          key={m.edge_id}
                          id={`merge-${m.edge_id}`}
                          className="rounded-md border border-line bg-raised p-3 text-sm"
                        >
                          <h3 className="flex flex-wrap items-center gap-2 font-semibold">
                            <KgEntityLink id={m.src_id} label={m.src_label} />
                            <code>same_as</code>
                            <KgEntityLink id={m.dst_id} label={m.dst_label} />
                            {m.score && <span className="chip">score {m.score}</span>}
                          </h3>
                          <p className="mt-1 text-xs text-muted">
                            Edge <code className="font-mono">{m.edge_id}</code> · Proposed by{" "}
                            {m.asserted_by} at{" "}
                            <time dateTime={m.valid_from || undefined}>{m.valid_from}</time>
                          </p>
                          {m.details && (
                            <details className="mt-2 text-xs">
                              <summary className="cursor-pointer text-muted">Details</summary>
                              <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded border border-line bg-surface p-2 font-mono text-xs">
                                {m.details}
                              </pre>
                            </details>
                          )}
                          <div className="mt-3 flex flex-wrap gap-2">
                            <button
                              type="button"
                              className="btn btn-primary"
                              disabled={anyMutating}
                              onClick={() =>
                                mergeMutation.mutate({
                                  edgeId: m.edge_id,
                                  survivor: m.src_id,
                                  merged: m.dst_id,
                                })
                              }
                            >
                              {mergingSrc ? "Merging…" : `Merge into ${srcButtonLabel}`}
                            </button>
                            <button
                              type="button"
                              className="btn"
                              disabled={anyMutating}
                              onClick={() =>
                                mergeMutation.mutate({
                                  edgeId: m.edge_id,
                                  survivor: m.dst_id,
                                  merged: m.src_id,
                                })
                              }
                            >
                              {mergingDst ? "Merging…" : `Merge into ${dstButtonLabel}`}
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>

              <section
                aria-labelledby="pc-h"
                className="rounded-lg border border-line bg-surface p-4"
              >
                <h2 id="pc-h" className="mb-3 text-lg font-semibold">
                  Proposed contradictions{" "}
                  <span className="chip">
                    {reviewQuery.data.queue.data.proposed_contradictions_label}
                  </span>
                </h2>
                {reviewQuery.data.queue.data.proposed_contradictions.length === 0 ? (
                  <p className="text-sm text-muted">No open contradictions.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left text-sm">
                      <thead>
                        <tr className="border-b border-line text-muted">
                          <th scope="col" className="px-2 py-1.5 font-medium">Edge</th>
                          <th scope="col" className="px-2 py-1.5 font-medium">Source entity</th>
                          <th scope="col" className="px-2 py-1.5 font-medium">Target entity</th>
                          <th scope="col" className="px-2 py-1.5 font-medium">Asserted by</th>
                          <th scope="col" className="px-2 py-1.5 font-medium">Details</th>
                        </tr>
                      </thead>
                      <tbody>
                        {reviewQuery.data.queue.data.proposed_contradictions.map((c) => (
                          <tr
                            key={c.edge_id}
                            className="border-b border-line last:border-b-0 hover:bg-hover"
                          >
                            <td className="px-2 py-1.5 font-mono text-xs">{c.edge_id}</td>
                            <td className="px-2 py-1.5">
                              <KgEntityLink id={c.src_id} label={c.src_external_id} />
                            </td>
                            <td className="px-2 py-1.5">
                              <KgEntityLink id={c.dst_id} label={c.dst_external_id} />
                            </td>
                            <td className="px-2 py-1.5">
                              {c.asserted_by}{" "}
                              <span className="text-xs text-muted">({c.valid_from})</span>
                            </td>
                            <td className="px-2 py-1.5">
                              <pre className="overflow-x-auto whitespace-pre-wrap font-mono text-xs">
                                {c.details}
                              </pre>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          <section
            aria-labelledby="draft-ont-h"
            className="rounded-lg border border-line bg-surface p-4"
          >
            <h2 id="draft-ont-h" className="mb-3 text-lg font-semibold">
              Draft ontology
            </h2>
            {!reviewQuery.data.drafts.ok ? (
              <p role="alert" className="text-sm text-danger">
                {reviewQuery.data.drafts.error.message}
              </p>
            ) : reviewQuery.data.drafts.data.classes.length === 0 &&
              reviewQuery.data.drafts.data.predicates.length === 0 ? (
              <p className="text-sm text-muted">
                No draft classes or predicates waiting to be published.
              </p>
            ) : (
              <div className="grid gap-4">
                {reviewQuery.data.drafts.data.classes.length > 0 && (
                  <div>
                    <h3 className="mb-2 text-sm font-semibold">
                      Draft classes{" "}
                      <span className="chip">{reviewQuery.data.drafts.data.classes.length}</span>
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Name</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Parent</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Description</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reviewQuery.data.drafts.data.classes.map((c) => {
                            const publishing =
                              busyKey === `publish:class:${c.name}` && publishMutation.isPending;
                            return (
                              <tr
                                key={c.name}
                                id={`draft-class-${c.name}`}
                                className="border-b border-line last:border-b-0 hover:bg-hover"
                              >
                                <td className="px-2 py-1.5">
                                  <code>{c.name}</code>{" "}
                                  <span className="text-xs text-muted">r{c.revision}</span>
                                </td>
                                <td className="px-2 py-1.5">
                                  <code>{c.parent}</code>
                                </td>
                                <td className="px-2 py-1.5">{c.description}</td>
                                <td className="px-2 py-1.5">
                                  <button
                                    type="button"
                                    className="btn btn-primary"
                                    disabled={anyMutating}
                                    onClick={() =>
                                      publishMutation.mutate({ kind: "class", name: c.name })
                                    }
                                  >
                                    {publishing ? "Publishing…" : "Publish class"}
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {reviewQuery.data.drafts.data.predicates.length > 0 && (
                  <div>
                    <h3 className="mb-2 text-sm font-semibold">
                      Draft predicates{" "}
                      <span className="chip">
                        {reviewQuery.data.drafts.data.predicates.length}
                      </span>
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left text-sm">
                        <thead>
                          <tr className="border-b border-line text-muted">
                            <th scope="col" className="px-2 py-1.5 font-medium">Name</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Domain → Range</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Description</th>
                            <th scope="col" className="px-2 py-1.5 font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {reviewQuery.data.drafts.data.predicates.map((p) => {
                            const publishing =
                              busyKey === `publish:predicate:${p.name}` &&
                              publishMutation.isPending;
                            return (
                              <tr
                                key={p.name}
                                id={`draft-predicate-${p.name}`}
                                className="border-b border-line last:border-b-0 hover:bg-hover"
                              >
                                <td className="px-2 py-1.5">
                                  <code>{p.name}</code>{" "}
                                  <span className="text-xs text-muted">r{p.revision}</span>
                                </td>
                                <td className="px-2 py-1.5 font-mono text-xs">
                                  {p.domain} → {p.range} ({p.cardinality})
                                </td>
                                <td className="px-2 py-1.5">{p.description}</td>
                                <td className="px-2 py-1.5">
                                  <button
                                    type="button"
                                    className="btn btn-primary"
                                    disabled={anyMutating}
                                    onClick={() =>
                                      publishMutation.mutate({ kind: "predicate", name: p.name })
                                    }
                                  >
                                    {publishing ? "Publishing…" : "Publish predicate"}
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      ) : null}
    </>
  );
}
