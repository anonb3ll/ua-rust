import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { getStartAccess } from "./agents";
import { ApiError, fetchSession } from "./api";
import { needsYouKey } from "./needsYou";
import { Problem } from "./Problem";
import {
  buildProposalItemEdits,
  buildStartFromPlanSearch,
  decideWorkProposal,
  draftFromProposalItem,
  formatTimeoutLimit,
  getProposalDecideAccess,
  PROPOSAL_BACKENDS,
  type ProposalDecisionInput,
  type ProposalItem,
  type ProposalItemEditDraft,
  proposalKeys,
  proposalStatusLabel,
  type WorkProposalDetail,
  workProposalDetailQuery,
} from "./proposals";
import { PRIORITIES, PRIORITY_LABEL, taskKeys } from "./tasks";
import { timeAgo } from "./time";

function Words({ children }: { children: string }) {
  return <bdi className="break-words">{children}</bdi>;
}

function itemStatusChip(status: string): string {
  if (status === "approved") return "chip chip-ok";
  if (status === "pending" || status === "approving") return "chip chip-warn";
  if (status === "rejected") return "chip chip-bad";
  return "chip";
}

export function ProposalDetailPage({ id }: { id: string }) {
  const client = useQueryClient();
  const trimmed = id.trim();
  const detail = useQuery(workProposalDetailQuery(trimmed));
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    staleTime: 60_000,
  });

  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [confirmRejectAll, setConfirmRejectAll] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);

  const decideAccess = getProposalDecideAccess(sessionQuery.data);
  const startAccess = getStartAccess(sessionQuery.data);

  const decide = useMutation({
    mutationFn: (vars: { decisions: ProposalDecisionInput[]; label: string }) =>
      decideWorkProposal(trimmed, vars.decisions),
    onMutate: () => {
      setNotice(null);
    },
    onSuccess: (res, vars) => {
      setEditingIndex(null);
      setConfirmRejectAll(false);
      const decidedIndexes = new Set(vars.decisions.map((d) => d.index));
      const approvedTasks = res.proposal.items
        .filter((it) => decidedIndexes.has(it.index) && it.status === "approved" && it.task_id != null)
        .map((it) => `#${it.task_id}`);
      const rejectedCount = vars.decisions.filter((d) => !d.approve).length;
      if (approvedTasks.length > 0) {
        const verb =
          approvedTasks.length === 1
            ? `Approved and created task ${approvedTasks[0]}.`
            : `Approved and created ${approvedTasks.length} tasks (${approvedTasks.join(", ")}).`;
        setNotice({ ok: true, text: `${verb} Nothing has started yet.` });
      } else if (rejectedCount > 0) {
        setNotice({
          ok: true,
          text: rejectedCount === 1 ? "Rejected 1 task from this plan." : `Rejected ${rejectedCount} tasks from this plan.`,
        });
      } else {
        setNotice({ ok: true, text: `${vars.label} saved.` });
      }
      client.setQueryData(proposalKeys.detail(trimmed), { proposal: res.proposal });
      void client.invalidateQueries({ queryKey: proposalKeys.all });
      void client.invalidateQueries({ queryKey: needsYouKey });
      void client.invalidateQueries({ queryKey: taskKeys.all });
    },
    onError: () => {
      // Refresh after a conflict (e.g. decided elsewhere or withdrawn) so the
      // page never keeps showing settled items as pending with live buttons.
      setEditingIndex(null);
      setConfirmRejectAll(false);
      void client.invalidateQueries({ queryKey: proposalKeys.detail(trimmed) });
      void client.invalidateQueries({ queryKey: proposalKeys.all });
      void client.invalidateQueries({ queryKey: needsYouKey });
    },
  });

  const proposal = detail.data?.proposal ?? null;
  const items = proposal?.items ?? [];
  const pendingItems = items.filter((it) => it.status === "pending");
  const approvingCount = items.filter((it) => it.status === "approving").length;
  const approvedCount = items.filter((it) => it.status === "approved").length;
  const rejectedCount = items.filter((it) => it.status === "rejected").length;
  const busy = decide.isPending;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/plans" className="text-sm">
          ← Plans
        </Link>
        <button
          type="button"
          className="btn"
          disabled={detail.isFetching}
          onClick={() => void detail.refetch()}
        >
          {detail.isFetching ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      {detail.isError && <ProposalError error={detail.error} />}

      {detail.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading proposed plan <span className="font-mono">{trimmed}</span>…
        </p>
      ) : !detail.isError && !proposal ? (
        <>
          <h1 className="text-2xl font-semibold">Proposed plan not found</h1>
          <p role="alert" className="my-3 text-sm text-danger">
            <span className="chip mr-2">404</span>
            Proposed plan {JSON.stringify(trimmed)} was not found.
          </p>
        </>
      ) : proposal ? (
        <ProposalBody
          proposal={proposal}
          pendingItems={pendingItems}
          approvingCount={approvingCount}
          approvedCount={approvedCount}
          rejectedCount={rejectedCount}
          decideAccess={decideAccess}
          startAccess={startAccess}
          busy={busy}
          notice={notice}
          decideError={decide.error}
          editingIndex={editingIndex}
          confirmRejectAll={confirmRejectAll}
          onEditOpen={(idx) => {
            setEditingIndex(idx);
            setConfirmRejectAll(false);
            decide.reset();
          }}
          onEditCancel={() => setEditingIndex(null)}
          onConfirmRejectAllChange={setConfirmRejectAll}
          onDecide={(decisions, label) => decide.mutate({ decisions, label })}
        />
      ) : null}
    </>
  );
}

function ProposalError({ error }: { error: Error }) {
  if (error instanceof ApiError && error.status === 403) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Access denied</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          <span className="chip chip-bad mr-2">403</span>
          {error.message}
        </p>
      </>
    );
  }
  if (error instanceof ApiError && error.status === 404) {
    return (
      <>
        <h1 className="text-2xl font-semibold">Proposed plan not found</h1>
        <p role="alert" className="my-3 text-sm text-danger">
          <span className="chip mr-2">404</span>
          {error.message}
        </p>
      </>
    );
  }
  return (
    <>
      <h1 className="text-2xl font-semibold">Proposed plan unavailable</h1>
      <Problem error={error} />
    </>
  );
}

function ProposalBody({
  proposal,
  pendingItems,
  approvingCount,
  approvedCount,
  rejectedCount,
  decideAccess,
  startAccess,
  busy,
  notice,
  decideError,
  editingIndex,
  confirmRejectAll,
  onEditOpen,
  onEditCancel,
  onConfirmRejectAllChange,
  onDecide,
}: {
  proposal: WorkProposalDetail;
  pendingItems: ProposalItem[];
  approvingCount: number;
  approvedCount: number;
  rejectedCount: number;
  decideAccess: ReturnType<typeof getProposalDecideAccess>;
  startAccess: ReturnType<typeof getStartAccess>;
  busy: boolean;
  notice: { ok: boolean; text: string } | null;
  decideError: Error | null;
  editingIndex: number | null;
  confirmRejectAll: boolean;
  onEditOpen: (index: number) => void;
  onEditCancel: () => void;
  onConfirmRejectAllChange: (v: boolean) => void;
  onDecide: (decisions: ProposalDecisionInput[], label: string) => void;
}) {
  const canDecide = decideAccess.allowed && !busy;

  return (
    <>
      <h1 className="text-2xl font-semibold">
        <Words>{proposal.title}</Words>
      </h1>
      <p className="mt-2 flex flex-wrap items-center gap-2 text-sm text-muted">
        <span className={itemStatusChip(proposal.status)}>{proposalStatusLabel(proposal.status)}</span>
        <span>
          Proposed by <Words>{proposal.proposer}</Words>
        </span>
        <span>·</span>
        <time dateTime={proposal.created_at} title={proposal.created_at}>
          {timeAgo(proposal.created_at) || proposal.created_at}
        </time>
        <span>·</span>
        <span>
          {pendingItems.length} pending
          {approvingCount > 0 ? ` · ${approvingCount} approval did not finish` : ""} · {approvedCount} approved ·{" "}
          {rejectedCount} rejected
        </span>
        <span>·</span>
        <span>reporting: {proposal.reporting_mode}</span>
      </p>

      {(proposal.status === "approving" || approvingCount > 0) && (
        <p role="alert" className="mt-4 rounded-lg border border-warn bg-surface px-4 py-3 text-sm text-warn">
          Approval did not finish for one or more items in this plan. Ask an operator to settle
          interrupted approvals before deciding those items again.
        </p>
      )}

      <section
        aria-labelledby="proposal-goal-h"
        className="mt-4 rounded-lg border border-line bg-surface p-4"
      >
        <h2 id="proposal-goal-h" className="text-sm font-semibold">
          Goal
        </h2>
        <p className="mt-1 text-sm whitespace-pre-wrap">
          {proposal.goal ? (
            <Words>{proposal.goal}</Words>
          ) : (
            <span className="text-muted">No goal provided.</span>
          )}
        </p>
        <p className="mt-2 text-xs text-muted">
          Plan titles, goals, and task notes are written by an agent and shown as plain text.
        </p>
      </section>

      <div
        role="note"
        className="mt-4 rounded-lg border border-line bg-surface px-4 py-3 text-sm"
      >
        <strong>Approving creates tasks only — nothing starts automatically.</strong>{" "}
        After approving, use each task&apos;s <strong>Start this task</strong> link to review and
        approve its Start preview, or open the task in Work.
      </div>

      {!decideAccess.loading && !decideAccess.allowed && decideAccess.message && (
        <p role="alert" className="mt-4 rounded-lg border border-warn bg-surface px-4 py-3 text-sm text-warn">
          {decideAccess.message}
        </p>
      )}

      {notice && (
        <p role="status" className={`mt-4 text-sm ${notice.ok ? "text-ok" : "text-warn"}`}>
          {notice.text}
        </p>
      )}

      {decideError && (
        <div className="mt-4">
          <Problem error={decideError} />
        </div>
      )}

      {pendingItems.length > 0 && (
        <div className="mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-line bg-surface p-3">
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canDecide}
            onClick={() =>
              onDecide(
                pendingItems.map((it) => ({ index: it.index, approve: true })),
                `Approve all (${pendingItems.length})`,
              )
            }
          >
            {busy ? "Saving…" : `Approve all pending (${pendingItems.length})`}
          </button>
          {!confirmRejectAll ? (
            <button
              type="button"
              className="btn"
              disabled={!canDecide}
              onClick={() => onConfirmRejectAllChange(true)}
            >
              Reject all pending ({pendingItems.length})
            </button>
          ) : (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="text-warn">Reject all {pendingItems.length} pending tasks?</span>
              <button
                type="button"
                className="btn btn-danger"
                disabled={!canDecide}
                onClick={() =>
                  onDecide(
                    pendingItems.map((it) => ({ index: it.index, approve: false })),
                    `Reject all (${pendingItems.length})`,
                  )
                }
              >
                Confirm reject all
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => onConfirmRejectAllChange(false)}
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      )}

      <section aria-labelledby="proposal-items-h" className="mt-5">
        <h2 id="proposal-items-h" className="mb-3 text-lg font-semibold">
          Proposed tasks ({proposal.items.length})
        </h2>
        <ol className="grid gap-4 list-none p-0 m-0">
          {proposal.items.map((item) => (
            <li key={item.index}>
              <ProposalItemCard
                item={item}
                canDecide={canDecide}
                busy={busy}
                startAccess={startAccess}
                isEditing={editingIndex === item.index}
                onEditOpen={() => onEditOpen(item.index)}
                onEditCancel={onEditCancel}
                onApprove={() =>
                  onDecide([{ index: item.index, approve: true }], `Approve item #${item.index + 1}`)
                }
                onApproveWithEdits={(edits) =>
                  onDecide(
                    [{ index: item.index, approve: true, edits }],
                    `Edit and approve item #${item.index + 1}`,
                  )
                }
                onReject={() =>
                  onDecide([{ index: item.index, approve: false }], `Reject item #${item.index + 1}`)
                }
              />
            </li>
          ))}
        </ol>
      </section>
    </>
  );
}

function ProposalItemCard({
  item,
  canDecide,
  busy,
  startAccess,
  isEditing,
  onEditOpen,
  onEditCancel,
  onApprove,
  onApproveWithEdits,
  onReject,
}: {
  item: ProposalItem;
  canDecide: boolean;
  busy: boolean;
  startAccess: ReturnType<typeof getStartAccess>;
  isEditing: boolean;
  onEditOpen: () => void;
  onEditCancel: () => void;
  onApprove: () => void;
  onApproveWithEdits: (edits: NonNullable<ProposalDecisionInput["edits"]>) => void;
  onReject: () => void;
}) {
  const pr = item.planned_run ?? null;
  const scopeRepo = item.scope?.repo?.trim() ?? "";
  const scopeFiles = item.scope?.files ?? [];
  const startSearch = buildStartFromPlanSearch(item);

  return (
    <article
      aria-labelledby={`proposal-item-${item.index}-h`}
      className="rounded-lg border border-line bg-surface p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h3 id={`proposal-item-${item.index}-h`} className="text-base font-semibold">
          <span className="mr-2 font-mono text-xs text-muted">#{item.index + 1}</span>
          <Words>{item.title}</Words>
        </h3>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className={itemStatusChip(item.status)}>{proposalStatusLabel(item.status)}</span>
          <span className="chip">{PRIORITY_LABEL[item.priority as keyof typeof PRIORITY_LABEL] ?? item.priority}</span>
          {item.edited && <span className="chip">edited</span>}
        </div>
      </div>

      {item.notes ? (
        <p className="mt-2 text-sm whitespace-pre-wrap">
          <Words>{item.notes}</Words>
        </p>
      ) : (
        <p className="mt-2 text-sm text-muted">No task notes.</p>
      )}

      <div className="mt-3 rounded-md border border-line bg-bg px-3 py-2 text-sm">
        {pr ? (
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <dt className="inline text-xs text-muted">Agent: </dt>
              <dd className="inline font-medium">
                <Words>{pr.agent}</Words>
              </dd>
            </div>
            <div>
              <dt className="inline text-xs text-muted">Computer: </dt>
              <dd className="inline font-medium">
                <Words>{pr.node}</Words>
              </dd>
            </div>
            <div>
              <dt className="inline text-xs text-muted">Backend: </dt>
              <dd className="inline font-mono text-xs">{pr.backend}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="inline text-xs text-muted">Folder: </dt>
              <dd className="inline font-mono text-xs break-all">
                <Words>{pr.cwd}</Words>
              </dd>
            </div>
            <div>
              <dt className="inline text-xs text-muted">Time limit: </dt>
              <dd className="inline">{formatTimeoutLimit(pr.timeout_s)}</dd>
            </div>
          </dl>
        ) : (
          <p className="m-0 text-xs text-muted">
            No planned run attached — approving creates an unassigned task.
          </p>
        )}
      </div>

      {(scopeRepo || scopeFiles.length > 0) && (
        <p className="mt-2 text-xs text-muted">
          Scope: {scopeRepo ? <Words>{scopeRepo}</Words> : "unspecified repo"}
          {scopeFiles.length > 0 && (
            <>
              {" · "}
              <Words>{scopeFiles.join(", ")}</Words>
            </>
          )}
        </p>
      )}

      {item.decided_by && (
        <p className="mt-2 text-xs text-muted">
          Decided by <Words>{item.decided_by}</Words>
          {item.decided_at ? ` · ${timeAgo(item.decided_at) || item.decided_at}` : ""}
        </p>
      )}

      {item.status === "pending" && !isEditing && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button type="button" className="btn btn-primary" disabled={!canDecide} onClick={onApprove}>
            Approve
          </button>
          <button type="button" className="btn" disabled={!canDecide} onClick={onEditOpen}>
            Edit
          </button>
          <button type="button" className="btn" disabled={!canDecide} onClick={onReject}>
            Reject
          </button>
        </div>
      )}

      {item.status === "pending" && isEditing && (
        <ItemEditForm
          item={item}
          busy={busy}
          canDecide={canDecide}
          onCancel={onEditCancel}
          onSubmit={onApproveWithEdits}
        />
      )}

      {item.status === "approved" && typeof item.task_id === "number" && (
        <div className="mt-3 grid gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Link to="/work" search={{ task: item.task_id }} className="btn no-underline">
              Open task #{item.task_id}
            </Link>
            {startSearch && startAccess.allowed && (
              <Link
                to="/agents"
                search={startSearch}
                className="btn btn-primary no-underline"
              >
                Start this task
              </Link>
            )}
            {startSearch && !startAccess.allowed && startAccess.reason !== "loading" && (
              <button
                type="button"
                className="btn"
                disabled
                aria-describedby={`start-denied-${item.index}`}
              >
                Start this task
              </button>
            )}
          </div>
          {startSearch && !startAccess.allowed && startAccess.reason !== "loading" && startAccess.message && (
            <p id={`start-denied-${item.index}`} className="m-0 text-xs text-warn">
              {startAccess.message}
            </p>
          )}
        </div>
      )}
    </article>
  );
}

function ItemEditForm({
  item,
  busy,
  canDecide,
  onCancel,
  onSubmit,
}: {
  item: ProposalItem;
  busy: boolean;
  canDecide: boolean;
  onCancel: () => void;
  onSubmit: (edits: NonNullable<ProposalDecisionInput["edits"]>) => void;
}) {
  const [draft, setDraft] = useState<ProposalItemEditDraft>(() => draftFromProposalItem(item));
  const [error, setError] = useState<string | null>(null);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const res = buildProposalItemEdits(item, draft);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setError(null);
    onSubmit(res.edits);
  }

  return (
    <form
      aria-label={`Edit proposed task #${item.index + 1}`}
      onSubmit={handleSubmit}
      className="mt-3 grid gap-3 rounded-md border border-line bg-bg p-3 text-sm"
    >
      <div className="grid gap-3 sm:grid-cols-3">
        <label className="grid gap-1 sm:col-span-2">
          <span className="text-xs text-muted">Task title</span>
          <input
            type="text"
            className="field"
            value={draft.title}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, title: e.target.value }))}
          />
        </label>
        <label className="grid gap-1">
          <span className="text-xs text-muted">Priority</span>
          <select
            className="field"
            value={draft.priority}
            disabled={busy}
            onChange={(e) => setDraft((d) => ({ ...d, priority: e.target.value }))}
          >
            {PRIORITIES.map((p) => (
              <option key={p} value={p}>
                {PRIORITY_LABEL[p]}
              </option>
            ))}
          </select>
        </label>
      </div>

      <label className="grid gap-1">
        <span className="text-xs text-muted">Task notes</span>
        <textarea
          rows={3}
          className="field"
          value={draft.notes}
          disabled={busy}
          onChange={(e) => setDraft((d) => ({ ...d, notes: e.target.value }))}
        />
      </label>

      <label className="flex items-center gap-2 text-xs">
        <input
          type="checkbox"
          checked={draft.hasPlannedRun}
          disabled={busy}
          onChange={(e) => setDraft((d) => ({ ...d, hasPlannedRun: e.target.checked }))}
        />
        <span>Include planned run (agent, computer, backend, folder, time limit)</span>
      </label>

      {draft.hasPlannedRun && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <label className="grid gap-1">
            <span className="text-xs text-muted">Agent</span>
            <input
              type="text"
              className="field"
              value={draft.agent}
              disabled={busy}
              onChange={(e) => setDraft((d) => ({ ...d, agent: e.target.value }))}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-xs text-muted">Computer (node)</span>
            <input
              type="text"
              className="field"
              value={draft.node}
              disabled={busy}
              onChange={(e) => setDraft((d) => ({ ...d, node: e.target.value }))}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-xs text-muted">Backend</span>
            <select
              className="field"
              value={draft.backend}
              disabled={busy}
              onChange={(e) => setDraft((d) => ({ ...d, backend: e.target.value }))}
            >
              {PROPOSAL_BACKENDS.map((b) => (
                <option key={b} value={b}>
                  {b}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 sm:col-span-2">
            <span className="text-xs text-muted">Folder (absolute path)</span>
            <input
              type="text"
              className="field font-mono text-xs"
              value={draft.cwd}
              disabled={busy}
              onChange={(e) => setDraft((d) => ({ ...d, cwd: e.target.value }))}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-xs text-muted">Time limit (seconds, 1-21600)</span>
            <input
              type="text"
              inputMode="numeric"
              className="field"
              value={draft.timeoutText}
              disabled={busy}
              onChange={(e) => setDraft((d) => ({ ...d, timeoutText: e.target.value }))}
            />
          </label>
        </div>
      )}

      {error && (
        <p role="alert" className="m-0 text-xs text-danger">
          {error}
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <button type="submit" className="btn btn-primary" disabled={!canDecide}>
          {busy ? "Saving…" : "Save edits & approve"}
        </button>
        <button type="button" className="btn" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
