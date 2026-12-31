import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { getStartAccess } from "./agents";
import { ApiError, fetchSession } from "./api";
import { parseCanonicalPositiveInt } from "./coord";
import { type LiveState, useProposalLive } from "./live";
import { needsYouKey } from "./needsYou";
import { Problem } from "./Problem";
import {
  buildProposalItemEdits,
  buildStartFromPlanSearch,
  DEFAULT_PLAN_START_HOURS,
  decideWorkProposal,
  draftFromProposalItem,
  findPlanStartForItem,
  formatLocalDateTime,
  formatStartTaskRefusal,
  formatTimeoutLimit,
  getPlanStartAccess,
  getProposalDecideAccess,
  isPlanStartEndedWithoutRun,
  MAX_PLAN_START_HOURS,
  MAX_PLAN_STARTS,
  MAX_PLANNED_RUN_TIMEOUT_MIN,
  MAX_STOP_REASON_LEN,
  type PlanStartAccess,
  type PlanStartPreview,
  type PlanStartRow,
  planStartReasonLabel,
  planStartStateLabel,
  previewWorkProposalStarts,
  PROPOSAL_BACKENDS,
  type ProposalDecisionInput,
  type ProposalItem,
  type ProposalItemEditDraft,
  proposalKeys,
  proposalStatusLabel,
  stopWorkProposalStarts,
  type WorkProposalDetail,
  type WorkProposalGetResponse,
  type WorkProposalStartsStopResponse,
  workProposalDetailQuery,
} from "./proposals";
import { PRIORITIES, PRIORITY_LABEL, taskKeys } from "./tasks";
import { timeAgo } from "./time";

const LIVE_LABEL: Record<LiveState, string> = {
  connecting: "Connecting…",
  live: "Live",
  offline: "Not live. Reload to reconnect.",
  "signed-out": "Signed out",
};

function Words({ children }: { children: string }) {
  return <bdi className="break-words">{children}</bdi>;
}

function RefusalNotice({
  id,
  message,
  technicalDetails,
  compact = false,
}: {
  id?: string;
  message: string;
  technicalDetails?: string | null;
  compact?: boolean;
}) {
  return (
    <div
      id={id}
      role={compact ? undefined : "alert"}
      className={
        compact
          ? "m-0 text-xs text-warn"
          : "mt-4 rounded-lg border border-warn bg-surface px-4 py-3 text-sm text-warn"
      }
    >
      <p className="m-0">{message}</p>
      {technicalDetails && (
        <details className="mt-1.5 text-xs text-muted">
          <summary className="cursor-pointer">Technical details</summary>
          <p className="mt-1 mb-0">{technicalDetails}</p>
        </details>
      )}
    </div>
  );
}

function itemStatusChip(status: string): string {
  if (status === "approved") return "chip chip-ok";
  if (status === "pending" || status === "approving") return "chip chip-warn";
  if (status === "rejected") return "chip chip-bad";
  return "chip";
}

function planStartChip(state: string): string {
  if (state === "active") return "chip chip-ok";
  if (state === "spent") return "chip chip-warn";
  if (state === "stopped" || state === "void") return "chip chip-bad";
  return "chip";
}

function prefersReducedMotion(): boolean {
  return Boolean(
    typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)")?.matches,
  );
}

type StartPreviewOrigin =
  | { kind: "batch" }
  | { kind: "item"; index: number }
  | { kind: "edit"; index: number };

type StartPreviewTrigger =
  | StartPreviewOrigin
  | { kind: "update" }
  | { kind: "refresh" }
  | { kind: "changed" };

interface StartFlowState {
  origin: StartPreviewOrigin;
  trigger: StartPreviewTrigger;
  decisions: ProposalDecisionInput[];
  label: string;
  validHoursText: string;
  validHours: number;
  loading: boolean;
  hasOpened: boolean;
  focusKey: number;
  preview: PlanStartPreview | null;
  error: Error | null;
  hoursError: string | null;
  changedNotice: string | null;
  confirming: boolean;
}

export function ProposalDetailPage({ id }: { id: string }) {
  const client = useQueryClient();
  const trimmed = id.trim();
  const live = useProposalLive(client, trimmed);
  const detail = useQuery(workProposalDetailQuery(trimmed));
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    staleTime: 60_000,
  });

  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [confirmRejectAll, setConfirmRejectAll] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [startFlow, setStartFlow] = useState<StartFlowState | null>(null);
  const [topError, setTopError] = useState<Error | null>(null);
  const [itemErrors, setItemErrors] = useState<Record<number, Error>>({});
  const [confirmingStop, setConfirmingStop] = useState(false);
  const [stopReason, setStopReason] = useState("");
  const [stopReceipt, setStopReceipt] = useState<WorkProposalStartsStopResponse | null>(null);
  const previewSeqRef = useRef(0);

  function setItemError(index: number, error: Error) {
    setItemErrors((cur) => ({ ...cur, [index]: error }));
  }

  function clearItemError(index: number) {
    setItemErrors((cur) => {
      if (!(index in cur)) return cur;
      const next = { ...cur };
      delete next[index];
      return next;
    });
  }

  const decideAccess = getProposalDecideAccess(sessionQuery.data);
  const planStartAccess = getPlanStartAccess(sessionQuery.data);
  const startAccess = getStartAccess(sessionQuery.data);

  const decide = useMutation({
    mutationFn: (vars: {
      decisions: ProposalDecisionInput[];
      label: string;
      targetIndex: number | null;
    }) => decideWorkProposal(trimmed, vars.decisions),
    onMutate: (vars) => {
      setNotice(null);
      if (vars.targetIndex === null) {
        setTopError(null);
      } else {
        clearItemError(vars.targetIndex);
      }
    },
    onSuccess: (res, vars) => {
      previewSeqRef.current += 1;
      setEditingIndex(null);
      setConfirmRejectAll(false);
      setStartFlow(null);
      setTopError(null);
      if (vars.targetIndex === null) {
        setItemErrors({});
      } else {
        clearItemError(vars.targetIndex);
      }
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
          text:
            rejectedCount === 1
              ? "Rejected 1 task from this plan."
              : `Rejected ${rejectedCount} tasks from this plan.`,
        });
      } else {
        setNotice({ ok: true, text: `${vars.label} saved.` });
      }
      client.setQueryData(proposalKeys.detail(trimmed), { proposal: res.proposal });
      void client.invalidateQueries({ queryKey: proposalKeys.all });
      void client.invalidateQueries({ queryKey: needsYouKey });
      void client.invalidateQueries({ queryKey: taskKeys.all });
    },
    onError: (err, vars) => {
      const asError = err instanceof Error ? err : new Error(String(err));
      if (vars.targetIndex === null) {
        setTopError(asError);
      } else {
        setItemError(vars.targetIndex, asError);
      }
      // Keep the edit form open on invalid-input refusals (400/403/etc.) so
      // typed edits are never lost. Close and refresh only on a 409 conflict
      // (for example, decided elsewhere or withdrawn).
      if (asError instanceof ApiError && asError.status === 409) {
        previewSeqRef.current += 1;
        setEditingIndex(null);
        setConfirmRejectAll(false);
        setStartFlow(null);
        void client.invalidateQueries({ queryKey: proposalKeys.detail(trimmed) });
        void client.invalidateQueries({ queryKey: proposalKeys.all });
        void client.invalidateQueries({ queryKey: needsYouKey });
      }
    },
  });

  const stopStarts = useMutation({
    mutationFn: (reason?: string) => stopWorkProposalStarts(trimmed, reason),
    onMutate: () => {
      setNotice(null);
      setStopReceipt(null);
    },
    onSuccess: (res) => {
      setConfirmingStop(false);
      setStopReason("");
      setStopReceipt(res);
      client.setQueryData<WorkProposalGetResponse>(proposalKeys.detail(trimmed), (old) =>
        old?.proposal ? { proposal: { ...old.proposal, starts: res.starts } } : old,
      );
      void client.invalidateQueries({ queryKey: proposalKeys.detail(trimmed) });
      void client.invalidateQueries({ queryKey: proposalKeys.all });
      void client.invalidateQueries({ queryKey: needsYouKey });
    },
  });

  function loadStartPreview(
    decisions: ProposalDecisionInput[],
    label: string,
    hours: number,
    changedNotice: string | null,
    keepEditOpen: boolean,
    origin: StartPreviewOrigin,
    trigger: StartPreviewTrigger,
    keepPanelOpen: boolean,
  ) {
    const seq = ++previewSeqRef.current;
    setNotice(null);
    if (origin.kind === "batch") {
      setTopError(null);
    } else {
      clearItemError(origin.index);
    }
    setConfirmRejectAll(false);
    if (!keepEditOpen) setEditingIndex(null);
    decide.reset();
    setStartFlow((cur) => ({
      origin,
      trigger,
      decisions,
      label,
      validHoursText: String(hours),
      validHours: hours,
      loading: true,
      hasOpened: keepPanelOpen ? Boolean(cur?.hasOpened) : false,
      focusKey: keepPanelOpen ? (cur?.focusKey ?? 0) : 0,
      preview: null,
      error: null,
      hoursError: null,
      changedNotice,
      confirming: false,
    }));
    void previewWorkProposalStarts(trimmed, decisions, hours).then(
      (res) => {
        if (seq !== previewSeqRef.current) return;
        setStartFlow((cur) => {
          if (!cur) return null;
          const openingNow = !cur.hasOpened;
          return {
            ...cur,
            loading: false,
            hasOpened: true,
            focusKey: openingNow ? seq : cur.focusKey,
            preview: res.preview,
            validHours: res.preview.valid_hours,
            validHoursText: String(res.preview.valid_hours),
            error: null,
          };
        });
      },
      (err: unknown) => {
        if (seq !== previewSeqRef.current) return;
        const asError = err instanceof Error ? err : new Error(String(err));
        if (asError instanceof ApiError && asError.status === 409) {
          void client.invalidateQueries({ queryKey: proposalKeys.detail(trimmed) });
          void client.invalidateQueries({ queryKey: proposalKeys.all });
          void client.invalidateQueries({ queryKey: needsYouKey });
        }
        if (!keepPanelOpen) {
          setStartFlow(null);
          if (origin.kind === "batch") {
            setTopError(asError);
          } else {
            setItemError(origin.index, asError);
            if (asError instanceof ApiError && asError.status === 409) {
              setEditingIndex(null);
            }
          }
          return;
        }
        setStartFlow((cur) => (cur ? { ...cur, loading: false, preview: null, error: asError } : null));
      },
    );
  }

  function handleChangeStartHours(text: string) {
    setStartFlow((cur) => (cur ? { ...cur, validHoursText: text, hoursError: null } : null));
  }

  function handleApplyStartHours(e: FormEvent) {
    e.preventDefault();
    if (!startFlow) return;
    const parsed = parseCanonicalPositiveInt(startFlow.validHoursText);
    if (parsed === null || parsed > MAX_PLAN_START_HOURS) {
      setStartFlow((cur) =>
        cur
          ? {
              ...cur,
              hoursError: `Valid hours must be a whole number between 1 and ${MAX_PLAN_START_HOURS}.`,
            }
          : null,
      );
      return;
    }
    loadStartPreview(
      startFlow.decisions,
      startFlow.label,
      parsed,
      null,
      editingIndex !== null,
      startFlow.origin,
      { kind: "update" },
      true,
    );
  }

  function handleConfirmStartFlow() {
    if (!startFlow || !startFlow.preview || startFlow.loading || startFlow.confirming) return;
    const { decisions, label, preview, origin } = startFlow;
    const hours = preview.valid_hours;
    const seq = ++previewSeqRef.current;
    setStartFlow((cur) => (cur ? { ...cur, confirming: true, error: null, changedNotice: null } : null));
    void decideWorkProposal(trimmed, decisions, {
      expected_preview_sha256: preview.preview_sha256,
      valid_hours: hours,
    }).then(
      (res) => {
        if (seq !== previewSeqRef.current) return;
        setStartFlow(null);
        setEditingIndex(null);
        setConfirmRejectAll(false);
        setTopError(null);
        if (origin.kind === "batch") {
          setItemErrors({});
        } else {
          clearItemError(origin.index);
        }
        const decidedIndexes = new Set(decisions.map((d) => d.index));
        const approvedTasks = res.proposal.items
          .filter((it) => decidedIndexes.has(it.index) && it.status === "approved" && it.task_id != null)
          .map((it) => `#${it.task_id}`);
        const startCount = preview.starts.length;
        const tasksText =
          approvedTasks.length === 1
            ? `task ${approvedTasks[0]}`
            : `${approvedTasks.length} tasks (${approvedTasks.join(", ")})`;
        const startsText = startCount === 1 ? "1 approved start" : `${startCount} approved starts`;
        setNotice({
          ok: true,
          text: `Approved and created ${tasksText} with ${startsText} (valid ${hours} h). Lead ${preview.lead} was notified and may start each once.`,
        });
        client.setQueryData(proposalKeys.detail(trimmed), { proposal: res.proposal });
        void client.invalidateQueries({ queryKey: proposalKeys.all });
        void client.invalidateQueries({ queryKey: needsYouKey });
        void client.invalidateQueries({ queryKey: taskKeys.all });
      },
      (err: unknown) => {
        if (seq !== previewSeqRef.current) return;
        const asError = err instanceof Error ? err : new Error(String(err));
        if (asError instanceof ApiError && asError.reasonCode === "plan_start_preview_changed") {
          void client.invalidateQueries({ queryKey: proposalKeys.detail(trimmed) });
          loadStartPreview(
            decisions,
            label,
            hours,
            "What would start changed since this preview was generated — nothing was approved. Review the updated preview below and confirm again.",
            editingIndex !== null,
            origin,
            { kind: "changed" },
            true,
          );
          return;
        }
        if (asError instanceof ApiError && asError.status === 409) {
          setStartFlow(null);
          setEditingIndex(null);
          setConfirmRejectAll(false);
          if (origin.kind === "batch") {
            setTopError(asError);
          } else {
            setItemError(origin.index, asError);
          }
          void client.invalidateQueries({ queryKey: proposalKeys.detail(trimmed) });
          void client.invalidateQueries({ queryKey: proposalKeys.all });
          void client.invalidateQueries({ queryKey: needsYouKey });
          return;
        }
        setStartFlow((cur) => (cur ? { ...cur, confirming: false, error: asError } : null));
      },
    );
  }

  function handleCancelStartFlow() {
    previewSeqRef.current += 1;
    setStartFlow(null);
  }

  const proposal = detail.data?.proposal ?? null;
  const items = proposal?.items ?? [];
  const pendingItems = items.filter((it) => it.status === "pending");
  const pendingPlannedItems = pendingItems.filter((it) => it.planned_run != null);
  const approvingCount = items.filter((it) => it.status === "approving").length;
  const approvedCount = items.filter((it) => it.status === "approved").length;
  const rejectedCount = items.filter((it) => it.status === "rejected").length;
  const busy = decide.isPending || stopStarts.isPending || Boolean(startFlow?.confirming);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link to="/plans" className="text-sm">
          ← Plans
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <span
            role="status"
            className={`text-sm ${
              live === "live" ? "text-ok" : live === "connecting" ? "text-muted" : "text-warn"
            }`}
          >
            {LIVE_LABEL[live]}
          </span>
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
          pendingPlannedItems={pendingPlannedItems}
          approvingCount={approvingCount}
          approvedCount={approvedCount}
          rejectedCount={rejectedCount}
          decideAccess={decideAccess}
          planStartAccess={planStartAccess}
          startAccess={startAccess}
          busy={busy}
          notice={notice}
          topError={topError}
          itemErrors={itemErrors}
          editingIndex={editingIndex}
          confirmRejectAll={confirmRejectAll}
          startFlow={startFlow}
          confirmingStop={confirmingStop}
          stopReason={stopReason}
          stopPending={stopStarts.isPending}
          stopError={stopStarts.error}
          stopReceipt={stopReceipt}
          onEditOpen={(idx) => {
            setEditingIndex(idx);
            setConfirmRejectAll(false);
            handleCancelStartFlow();
            decide.reset();
            clearItemError(idx);
          }}
          onEditCancel={() => {
            if (editingIndex !== null) clearItemError(editingIndex);
            setEditingIndex(null);
            handleCancelStartFlow();
          }}
          onEditDraftChanged={() => {
            if (startFlow) handleCancelStartFlow();
          }}
          onConfirmRejectAllChange={setConfirmRejectAll}
          onDecide={(decisions, label, targetIndex) =>
            decide.mutate({ decisions, label, targetIndex })
          }
          onOpenStartPreview={(decisions, label, keepEditOpen, origin) =>
            loadStartPreview(
              decisions,
              label,
              DEFAULT_PLAN_START_HOURS,
              null,
              keepEditOpen,
              origin,
              origin,
              false,
            )
          }
          onChangeStartHours={handleChangeStartHours}
          onApplyStartHours={handleApplyStartHours}
          onRefreshStartPreview={() => {
            if (!startFlow) return;
            loadStartPreview(
              startFlow.decisions,
              startFlow.label,
              startFlow.validHours,
              null,
              editingIndex !== null,
              startFlow.origin,
              { kind: "refresh" },
              true,
            );
          }}
          onConfirmStartFlow={handleConfirmStartFlow}
          onCancelStartFlow={handleCancelStartFlow}
          onOpenStopForm={() => {
            stopStarts.reset();
            setConfirmingStop(true);
          }}
          onCancelStopForm={() => {
            stopStarts.reset();
            setConfirmingStop(false);
          }}
          onChangeStopReason={setStopReason}
          onStopStarts={(reason) => stopStarts.mutate(reason)}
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
        <div role="alert" className="my-3 text-sm text-danger">
          <p className="m-0">
            <span className="chip chip-bad mr-2">403</span>
            You do not have permission to view this plan — ask your administrator for access.
          </p>
          {error.message && (
            <details className="mt-1.5 text-xs text-muted">
              <summary className="cursor-pointer">Technical details</summary>
              <p className="mt-1 mb-0">{error.message}</p>
            </details>
          )}
        </div>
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
  pendingPlannedItems,
  approvingCount,
  approvedCount,
  rejectedCount,
  decideAccess,
  planStartAccess,
  startAccess,
  busy,
  notice,
  topError,
  itemErrors,
  editingIndex,
  confirmRejectAll,
  startFlow,
  confirmingStop,
  stopReason,
  stopPending,
  stopError,
  stopReceipt,
  onEditOpen,
  onEditCancel,
  onEditDraftChanged,
  onConfirmRejectAllChange,
  onDecide,
  onOpenStartPreview,
  onChangeStartHours,
  onApplyStartHours,
  onRefreshStartPreview,
  onConfirmStartFlow,
  onCancelStartFlow,
  onOpenStopForm,
  onCancelStopForm,
  onChangeStopReason,
  onStopStarts,
}: {
  proposal: WorkProposalDetail;
  pendingItems: ProposalItem[];
  pendingPlannedItems: ProposalItem[];
  approvingCount: number;
  approvedCount: number;
  rejectedCount: number;
  decideAccess: ReturnType<typeof getProposalDecideAccess>;
  planStartAccess: PlanStartAccess;
  startAccess: ReturnType<typeof getStartAccess>;
  busy: boolean;
  notice: { ok: boolean; text: string } | null;
  topError: Error | null;
  itemErrors: Record<number, Error>;
  editingIndex: number | null;
  confirmRejectAll: boolean;
  startFlow: StartFlowState | null;
  confirmingStop: boolean;
  stopReason: string;
  stopPending: boolean;
  stopError: Error | null;
  stopReceipt: WorkProposalStartsStopResponse | null;
  onEditOpen: (index: number) => void;
  onEditCancel: () => void;
  onEditDraftChanged: () => void;
  onConfirmRejectAllChange: (v: boolean) => void;
  onDecide: (
    decisions: ProposalDecisionInput[],
    label: string,
    targetIndex: number | null,
  ) => void;
  onOpenStartPreview: (
    decisions: ProposalDecisionInput[],
    label: string,
    keepEditOpen: boolean,
    origin: StartPreviewOrigin,
  ) => void;
  onChangeStartHours: (text: string) => void;
  onApplyStartHours: (e: FormEvent) => void;
  onRefreshStartPreview: () => void;
  onConfirmStartFlow: () => void;
  onCancelStartFlow: () => void;
  onOpenStopForm: () => void;
  onCancelStopForm: () => void;
  onChangeStopReason: (reason: string) => void;
  onStopStarts: (reason?: string) => void;
}) {
  const canDecide = decideAccess.allowed && !busy;
  const canPlanStart = planStartAccess.visible && planStartAccess.allowed && !busy;
  const tooManyForBatchStart = pendingPlannedItems.length > MAX_PLAN_STARTS;
  const starts = proposal.starts ?? [];
  const unpaidWithoutPlanned = pendingItems.length - pendingPlannedItems.length;
  const batchPreviewLoading = Boolean(startFlow?.loading && startFlow.trigger.kind === "batch");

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
        <time dateTime={proposal.created_at} title={formatLocalDateTime(proposal.created_at)}>
          {timeAgo(proposal.created_at) || formatLocalDateTime(proposal.created_at)}
        </time>
        <span>·</span>
        <span>
          {pendingItems.length} pending
          {approvingCount > 0 ? ` · ${approvingCount} approval did not finish` : ""} · {approvedCount} approved ·{" "}
          {rejectedCount} rejected
        </span>
        {proposal.reporting_mode && proposal.reporting_mode !== "final_only" && (
          <>
            <span>·</span>
            <span>
              {proposal.reporting_mode === "milestones" ? (
                "Updates at milestones"
              ) : (
                <Words>{proposal.reporting_mode}</Words>
              )}
            </span>
          </>
        )}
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
        {planStartAccess.visible ? (
          <>
            <strong>Approve creates tasks only — nothing starts automatically.</strong>{" "}
            Choose <strong>Approve and start</strong> to preview the exact agent, folder, time
            limit, and full prompt for each planned run before allowing the plan&apos;s lead to
            start each once.
          </>
        ) : (
          <>
            <strong>Approving creates tasks only — nothing starts automatically.</strong>{" "}
            After approving, use each task&apos;s <strong>Start this task</strong> link to review
            and approve its Start preview, or open the task in Work.
          </>
        )}
      </div>

      {!decideAccess.loading && !decideAccess.allowed && decideAccess.message && (
        <RefusalNotice
          message={decideAccess.message}
          technicalDetails={decideAccess.technicalDetails}
        />
      )}

      {decideAccess.allowed &&
        planStartAccess.visible &&
        !planStartAccess.allowed &&
        planStartAccess.message && (
          <RefusalNotice
            message={planStartAccess.message}
            technicalDetails={planStartAccess.technicalDetails}
          />
        )}

      {notice && (
        <p role="status" className={`mt-4 text-sm ${notice.ok ? "text-ok" : "text-warn"}`}>
          {notice.text}
        </p>
      )}

      {topError && (
        <div className="mt-4">
          <Problem error={topError} />
        </div>
      )}

      {pendingItems.length > 0 && (
        <div className="mt-4 grid gap-2 rounded-lg border border-line bg-surface p-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canDecide}
              onClick={() =>
                onDecide(
                  pendingItems.map((it) => ({ index: it.index, approve: true })),
                  `Approve all (${pendingItems.length})`,
                  null,
                )
              }
            >
              {busy ? "Saving…" : `Approve all pending (${pendingItems.length})`}
            </button>
            {planStartAccess.visible && pendingPlannedItems.length > 0 && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={!canPlanStart || tooManyForBatchStart || batchPreviewLoading}
                onClick={() =>
                  onOpenStartPreview(
                    pendingPlannedItems.map((it) => ({ index: it.index, approve: true })),
                    `Approve and start (${pendingPlannedItems.length})`,
                    false,
                    { kind: "batch" },
                  )
                }
              >
                {batchPreviewLoading
                  ? "Loading preview…"
                  : `Approve and start (${pendingPlannedItems.length})`}
              </button>
            )}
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
                      null,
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
          {planStartAccess.visible && tooManyForBatchStart && (
            <p className="m-0 text-xs text-muted">
              One decision can approve at most {MAX_PLAN_STARTS} starts. Approve items individually
              using each item&apos;s Approve and start button.
            </p>
          )}
          {planStartAccess.visible &&
            pendingPlannedItems.length > 0 &&
            !tooManyForBatchStart &&
            unpaidWithoutPlanned > 0 && (
              <p className="m-0 text-xs text-muted">
                Approve and start covers the {pendingPlannedItems.length} pending{" "}
                {pendingPlannedItems.length === 1 ? "item" : "items"} with a planned run;{" "}
                {unpaidWithoutPlanned} {unpaidWithoutPlanned === 1 ? "item" : "items"} without a
                planned run stay pending so you can approve or reject{" "}
                {unpaidWithoutPlanned === 1 ? "it" : "them"} separately.
              </p>
            )}
        </div>
      )}

      {startFlow && startFlow.hasOpened && (
        <PlanStartPreviewPanel
          flow={startFlow}
          canConfirm={canPlanStart}
          onChangeHours={onChangeStartHours}
          onApplyHours={onApplyStartHours}
          onRefresh={onRefreshStartPreview}
          onConfirm={onConfirmStartFlow}
          onCancel={onCancelStartFlow}
        />
      )}

      {(starts.length > 0 || stopReceipt) && (
        <PlanStartsSection
          starts={starts}
          items={proposal.items}
          canStop={decideAccess.allowed && !busy}
          confirmingStop={confirmingStop}
          stopReason={stopReason}
          stopPending={stopPending}
          stopError={stopError}
          stopReceipt={stopReceipt}
          onOpenStopForm={onOpenStopForm}
          onCancelStopForm={onCancelStopForm}
          onChangeStopReason={onChangeStopReason}
          onStopStarts={onStopStarts}
        />
      )}

      <section aria-labelledby="proposal-items-h" className="mt-5">
        <h2 id="proposal-items-h" className="mb-3 text-lg font-semibold">
          Proposed tasks ({proposal.items.length})
        </h2>
        <ol className="grid gap-4 list-none p-0 m-0">
          {proposal.items.map((item) => {
            const itemStart = findPlanStartForItem(starts, item);
            const itemPreviewLoading = Boolean(
              startFlow?.loading &&
                startFlow.trigger.kind === "item" &&
                startFlow.trigger.index === item.index,
            );
            const editPreviewLoading = Boolean(
              startFlow?.loading &&
                startFlow.trigger.kind === "edit" &&
                startFlow.trigger.index === item.index,
            );
            return (
              <li key={item.index}>
                <ProposalItemCard
                  item={item}
                  itemStart={itemStart}
                  itemError={itemErrors[item.index] ?? null}
                  itemPreviewLoading={itemPreviewLoading}
                  editPreviewLoading={editPreviewLoading}
                  canDecide={canDecide}
                  planStartAccess={planStartAccess}
                  canPlanStart={canPlanStart}
                  busy={busy}
                  startAccess={startAccess}
                  isEditing={editingIndex === item.index}
                  editPreviewOpen={editingIndex === item.index && startFlow !== null}
                  onEditOpen={() => onEditOpen(item.index)}
                  onEditCancel={onEditCancel}
                  onEditDraftChanged={onEditDraftChanged}
                  onApprove={() =>
                    onDecide(
                      [{ index: item.index, approve: true }],
                      `Approve item #${item.index + 1}`,
                      item.index,
                    )
                  }
                  onApproveAndStart={() =>
                    onOpenStartPreview(
                      [{ index: item.index, approve: true }],
                      `Approve and start item #${item.index + 1}`,
                      false,
                      { kind: "item", index: item.index },
                    )
                  }
                  onApproveWithEdits={(edits) =>
                    onDecide(
                      [{ index: item.index, approve: true, edits }],
                      `Edit and approve item #${item.index + 1}`,
                      item.index,
                    )
                  }
                  onPreviewEditsAndStart={(edits) =>
                    onOpenStartPreview(
                      [{ index: item.index, approve: true, edits }],
                      `Edit, approve and start item #${item.index + 1}`,
                      true,
                      { kind: "edit", index: item.index },
                    )
                  }
                  onReject={() =>
                    onDecide(
                      [{ index: item.index, approve: false }],
                      `Reject item #${item.index + 1}`,
                      item.index,
                    )
                  }
                />
              </li>
            );
          })}
        </ol>
      </section>
    </>
  );
}

function PlanStartPreviewPanel({
  flow,
  canConfirm,
  onChangeHours,
  onApplyHours,
  onRefresh,
  onConfirm,
  onCancel,
}: {
  flow: StartFlowState;
  canConfirm: boolean;
  onChangeHours: (text: string) => void;
  onApplyHours: (e: FormEvent) => void;
  onRefresh: () => void;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const [expandedPrompts, setExpandedPrompts] = useState<Record<number, boolean>>({});
  const headingRef = useRef<HTMLHeadingElement>(null);
  const preview = flow.preview;
  const hoursDirty = preview !== null && flow.validHoursText.trim() !== String(preview.valid_hours);
  const updatingPreview = flow.loading && flow.trigger.kind === "update";
  const refreshingPreview = flow.loading && flow.trigger.kind === "refresh";

  useEffect(() => {
    if (flow.focusKey <= 0) return;
    const heading = headingRef.current;
    if (!heading) return;
    heading.focus({ preventScroll: true });
    heading.scrollIntoView?.({
      behavior: prefersReducedMotion() ? "auto" : "smooth",
      block: "start",
    });
  }, [flow.focusKey]);

  function togglePrompt(idx: number) {
    setExpandedPrompts((cur) => ({ ...cur, [idx]: !cur[idx] }));
  }

  return (
    <section
      aria-label="Approve and start preview"
      className="mt-4 grid gap-3 rounded-lg border border-warn bg-surface p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 ref={headingRef} tabIndex={-1} className="text-base font-semibold">
            Approve and start preview
          </h2>
          <p className="mt-1 text-xs text-muted">
            Review every agent, folder, time limit, and full prompt below. Confirming approves the
            tasks and one start per item; any change before you confirm cancels the decision.
          </p>
          <p className="mt-1 text-xs text-muted">
            The folder is where a run starts, not a limit on what it can reach. What else it can
            read or change depends on the agent&apos;s own settings on that computer.
          </p>
        </div>
        <button type="button" className="btn" disabled={flow.confirming} onClick={onCancel}>
          Cancel
        </button>
      </div>

      <form onSubmit={onApplyHours} className="flex flex-wrap items-end gap-2 text-sm">
        <label className="grid gap-1">
          <span className="text-xs text-muted">Valid for (hours, 1-{MAX_PLAN_START_HOURS})</span>
          <input
            type="text"
            inputMode="numeric"
            className="field w-28"
            value={flow.validHoursText}
            disabled={flow.loading || flow.confirming}
            onChange={(e) => onChangeHours(e.target.value)}
          />
        </label>
        <button
          type="submit"
          className="btn"
          disabled={flow.loading || flow.confirming}
        >
          {updatingPreview ? "Loading preview…" : "Update preview"}
        </button>
        <button
          type="button"
          className="btn"
          disabled={flow.loading || flow.confirming}
          onClick={onRefresh}
        >
          {refreshingPreview ? "Loading preview…" : "Refresh preview"}
        </button>
      </form>

      {flow.hoursError && (
        <p role="alert" className="m-0 text-xs text-danger">
          {flow.hoursError}
        </p>
      )}

      {hoursDirty && (
        <p role="status" className="m-0 text-xs text-warn">
          Hours changed — Update preview first before confirming.
        </p>
      )}

      {flow.changedNotice && (
        <p role="alert" className="m-0 rounded-md border border-warn bg-bg px-3 py-2 text-sm text-warn">
          {flow.changedNotice}
        </p>
      )}

      {flow.loading && (
        <p role="status" className="m-0 text-sm text-muted">
          Loading start preview from the hub…
        </p>
      )}

      {flow.error && <Problem error={flow.error} />}

      {preview && (
        <>
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 rounded-md border border-line bg-bg px-3 py-2 text-xs sm:grid-cols-3">
            <div>
              <dt className="inline text-muted">Lead agent: </dt>
              <dd className="inline font-medium">
                <Words>{preview.lead}</Words>
              </dd>
            </div>
            <div>
              <dt className="inline text-muted">Valid for: </dt>
              <dd className="inline font-medium">{preview.valid_hours} h</dd>
            </div>
            <div>
              <dt className="inline text-muted">Max live runs: </dt>
              <dd className="inline font-medium">{preview.max_live_per_plan}</dd>
            </div>
          </dl>

          <details className="rounded-md border border-line bg-bg px-3 py-2 text-xs">
            <summary className="cursor-pointer text-muted">Technical details</summary>
            <dl className="mt-2 grid gap-1">
              <div>
                <dt className="inline text-muted">Review: </dt>
                <dd className="inline">
                  <Words>{preview.review}</Words>
                </dd>
              </div>
              <div>
                <dt className="inline text-muted">Preview SHA-256: </dt>
                <dd className="inline font-mono break-all">{preview.preview_sha256}</dd>
              </div>
              {preview.starts
                .filter((s) => Boolean(s.cwd_realpath && s.cwd_realpath === s.cwd))
                .map((s) => (
                  <div key={s.index}>
                    <dt className="inline text-muted">
                      {preview.starts.length === 1
                        ? "Resolved folder: "
                        : `Resolved folder (#${s.index + 1}): `}
                    </dt>
                    <dd className="inline font-mono break-all">
                      <Words>{s.cwd_realpath ?? s.cwd}</Words>
                    </dd>
                  </div>
                ))}
            </dl>
          </details>

          <ol className="grid gap-3 list-none p-0 m-0">
            {preview.starts.map((s) => {
              const charCount = Array.from(s.prompt).length;
              const expanded = Boolean(expandedPrompts[s.index]);
              return (
                <li
                  key={s.index}
                  className="grid gap-2 rounded-md border border-line bg-bg p-3 text-sm"
                >
                  <div className="font-semibold">
                    <span className="mr-2 font-mono text-xs text-muted">#{s.index + 1}</span>
                    <Words>{s.title}</Words>
                  </div>
                  <dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
                    <div>
                      <dt className="inline text-muted">Agent: </dt>
                      <dd className="inline font-medium">
                        <Words>{s.agent}</Words>
                      </dd>
                    </div>
                    <div>
                      <dt className="inline text-muted">Computer: </dt>
                      <dd className="inline font-medium">
                        <Words>{s.node}</Words>
                      </dd>
                    </div>
                    <div>
                      <dt className="inline text-muted">Backend: </dt>
                      <dd className="inline font-mono">{s.backend}</dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="inline text-muted">Folder: </dt>
                      <dd className="inline font-mono break-all">
                        <Words>{s.cwd}</Words>
                      </dd>
                      {s.cwd_realpath && s.cwd_realpath !== s.cwd && (
                        <span className="ml-1 text-muted">
                          (resolved:{" "}
                          <span className="font-mono">
                            <Words>{s.cwd_realpath}</Words>
                          </span>
                          )
                        </span>
                      )}
                    </div>
                    <div>
                      <dt className="inline text-muted">Time limit: </dt>
                      <dd className="inline">{formatTimeoutLimit(s.timeout_s)}</dd>
                    </div>
                  </dl>
                  <div>
                    <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                      <p className="m-0 text-xs font-medium text-muted">
                        Full prompt ({charCount} characters
                        {expanded ? ", showing all" : ", scroll or expand to read all"})
                      </p>
                      <button
                        type="button"
                        className="btn text-xs"
                        aria-expanded={expanded}
                        onClick={() => togglePrompt(s.index)}
                      >
                        {expanded ? "Collapse prompt" : "Expand prompt"}
                      </button>
                    </div>
                    <pre
                      className={`m-0 overflow-auto rounded border border-line bg-surface p-2 font-mono text-xs whitespace-pre-wrap break-words ${
                        expanded ? "" : "max-h-64"
                      }`}
                    >
                      {s.prompt}
                    </pre>
                  </div>
                </li>
              );
            })}
          </ol>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canConfirm || flow.loading || flow.confirming || hoursDirty}
              onClick={onConfirm}
            >
              {flow.confirming ? "Approving…" : "Confirm approve and start"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={flow.confirming}
              onClick={onCancel}
            >
              Cancel
            </button>
          </div>
        </>
      )}
    </section>
  );
}

function PlanStartsSection({
  starts,
  items,
  canStop,
  confirmingStop,
  stopReason,
  stopPending,
  stopError,
  stopReceipt,
  onOpenStopForm,
  onCancelStopForm,
  onChangeStopReason,
  onStopStarts,
}: {
  starts: PlanStartRow[];
  items: ProposalItem[];
  canStop: boolean;
  confirmingStop: boolean;
  stopReason: string;
  stopPending: boolean;
  stopError: Error | null;
  stopReceipt: WorkProposalStartsStopResponse | null;
  onOpenStopForm: () => void;
  onCancelStopForm: () => void;
  onChangeStopReason: (reason: string) => void;
  onStopStarts: (reason?: string) => void;
}) {
  const hasStoppable = starts.some((s) => s.state === "active" || s.state === "spent");
  const itemByIndex = new Map(items.map((it) => [it.index, it]));

  function handleStopSubmit(e: FormEvent) {
    e.preventDefault();
    onStopStarts(stopReason.trim() || undefined);
  }

  return (
    <section
      aria-labelledby="proposal-starts-h"
      className="mt-5 grid gap-3 rounded-lg border border-line bg-surface p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 id="proposal-starts-h" className="text-base font-semibold">
            Approved starts ({starts.length})
          </h2>
          <p className="mt-0.5 text-xs text-muted">
            One-shot starts approved with this plan. Stopping cancels approved starts that have not
            begun; work already running on a computer keeps running until you stop it from its run
            page or the Agents page, and finished runs are not affected.
          </p>
        </div>
        {hasStoppable && !confirmingStop && (
          <button
            type="button"
            className="btn btn-danger"
            disabled={!canStop || stopPending}
            onClick={onOpenStopForm}
          >
            {stopPending ? "Stopping…" : "Stop starts"}
          </button>
        )}
      </div>

      {confirmingStop && (
        <form
          aria-label="Confirm stop starts"
          onSubmit={handleStopSubmit}
          className="grid gap-2 rounded-md border border-warn bg-bg p-3 text-sm"
        >
          <p className="m-0 text-xs text-muted">
            This cancels approved starts that have not begun. Work already in progress keeps
            running; stop it from its run page or the Agents page.
          </p>
          <label className="grid gap-1">
            <span className="text-xs text-muted">
              Reason (optional, up to {MAX_STOP_REASON_LEN} characters)
            </span>
            <input
              type="text"
              className="field"
              maxLength={MAX_STOP_REASON_LEN}
              placeholder="Why these starts are being stopped"
              value={stopReason}
              disabled={stopPending}
              onChange={(e) => onChangeStopReason(e.target.value)}
            />
          </label>
          {stopError && <Problem error={stopError} />}
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" className="btn btn-danger" disabled={!canStop || stopPending}>
              {stopPending ? "Stopping…" : "Confirm stop starts"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={stopPending}
              onClick={onCancelStopForm}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {stopReceipt && (
        <div role="status" className="grid gap-2 rounded-md border border-line bg-bg p-3 text-sm">
          <p className="m-0">
            <strong>Stop starts complete:</strong>{" "}
            {stopReceipt.stopped_tasks.length === 0 && stopReceipt.cancelled.length === 0
              ? "No unspent starts or queued runs remained to stop (a finished run is not affected)."
              : `${stopReceipt.stopped_tasks.length} unspent ${
                  stopReceipt.stopped_tasks.length === 1 ? "start" : "starts"
                } revoked, ${stopReceipt.cancelled.length} queued ${
                  stopReceipt.cancelled.length === 1 ? "run" : "runs"
                } cancelled.`}
          </p>
          {stopReceipt.running.length > 0 && (
            <div role="alert" className="rounded border border-warn bg-surface p-2 text-xs text-warn">
              <p className="m-0 font-semibold">
                Already running on a computer (not stopped by Stop starts):
              </p>
              <p className="m-0 mt-1">
                Stop it from its run page or the{" "}
                <Link to="/agents" className="underline">
                  Agents page
                </Link>
                .
              </p>
              <ul className="mt-1 mb-0 pl-4">
                {stopReceipt.running.map((r) => (
                  <li key={r.run_id}>
                    Task #{r.task_id}:{" "}
                    <Link to="/runs/$id" params={{ id: r.run_id }} className="font-mono underline">
                      {r.run_id}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      <ul className="grid gap-2 list-none p-0 m-0">
        {starts.map((s) => {
          const item = itemByIndex.get(s.index);
          const cwd = s.start_args?.node_cwd ?? item?.planned_run?.cwd ?? null;
          const timeoutS = s.start_args?.node_timeout_s ?? item?.planned_run?.timeout_s ?? null;
          return (
            <li
              key={`${s.index}-${s.approval_id}`}
              className="grid gap-1 rounded-md border border-line bg-bg px-3 py-2 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={planStartChip(s.state)}>{planStartStateLabel(s.state)}</span>
                  {s.state_reason && s.state_reason !== s.state && (
                    <span className="text-muted">
                      (<Words>{planStartReasonLabel(s.state_reason)}</Words>)
                    </span>
                  )}
                  <Link to="/work" search={{ task: s.task_id }} className="font-medium">
                    Task #{s.task_id}
                  </Link>
                  <span className="text-muted">· item #{s.index + 1}</span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Link to="/approvals/$id" params={{ id: String(s.approval_id) }}>
                    Approval #{s.approval_id}
                  </Link>
                  {s.run_id && (
                    <Link to="/runs/$id" params={{ id: s.run_id }} className="font-mono">
                      Run {s.run_id}
                    </Link>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-muted">
                <span>
                  Lead: <Words>{s.lead}</Words> → Agent: <Words>{s.agent}</Words> on{" "}
                  <Words>{s.node}</Words>
                </span>
                {cwd && (
                  <span>
                    Folder: <span className="font-mono"><Words>{cwd}</Words></span>
                  </span>
                )}
                {typeof timeoutS === "number" && <span>Time limit: {formatTimeoutLimit(timeoutS)}</span>}
                <span>
                  Expires:{" "}
                  <time dateTime={s.expires_at}>{formatLocalDateTime(s.expires_at)}</time>
                </span>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function ProposalItemCard({
  item,
  itemStart,
  itemError,
  itemPreviewLoading,
  editPreviewLoading,
  canDecide,
  planStartAccess,
  canPlanStart,
  busy,
  startAccess,
  isEditing,
  editPreviewOpen,
  onEditOpen,
  onEditCancel,
  onEditDraftChanged,
  onApprove,
  onApproveAndStart,
  onApproveWithEdits,
  onPreviewEditsAndStart,
  onReject,
}: {
  item: ProposalItem;
  itemStart: PlanStartRow | null;
  itemError: Error | null;
  itemPreviewLoading: boolean;
  editPreviewLoading: boolean;
  canDecide: boolean;
  planStartAccess: PlanStartAccess;
  canPlanStart: boolean;
  busy: boolean;
  startAccess: ReturnType<typeof getStartAccess>;
  isEditing: boolean;
  editPreviewOpen: boolean;
  onEditOpen: () => void;
  onEditCancel: () => void;
  onEditDraftChanged: () => void;
  onApprove: () => void;
  onApproveAndStart: () => void;
  onApproveWithEdits: (edits: NonNullable<ProposalDecisionInput["edits"]>) => void;
  onPreviewEditsAndStart: (edits: NonNullable<ProposalDecisionInput["edits"]>) => void;
  onReject: () => void;
}) {
  const pr = item.planned_run ?? null;
  const scopeRepo = item.scope?.repo?.trim() ?? "";
  const scopeFiles = item.scope?.files ?? [];
  const startSearch = buildStartFromPlanSearch(item);
  const startRunId = itemStart?.run_id?.trim() || null;
  const showStartThisTask = Boolean(
    startSearch && (!itemStart || isPlanStartEndedWithoutRun(itemStart)),
  );
  const startRefusal = showStartThisTask ? formatStartTaskRefusal(startAccess) : null;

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
          {item.decided_at && (
            <>
              {" · "}
              <time dateTime={item.decided_at} title={formatLocalDateTime(item.decided_at)}>
                {timeAgo(item.decided_at) || formatLocalDateTime(item.decided_at)}
              </time>
            </>
          )}
        </p>
      )}

      {item.status === "pending" && !isEditing && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button type="button" className="btn btn-primary" disabled={!canDecide} onClick={onApprove}>
            Approve
          </button>
          {planStartAccess.visible && pr && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canPlanStart || itemPreviewLoading}
              onClick={onApproveAndStart}
            >
              {itemPreviewLoading ? "Loading preview…" : "Approve and start"}
            </button>
          )}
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
          showPlanStart={planStartAccess.visible}
          canPlanStart={canPlanStart}
          previewLoading={editPreviewLoading}
          previewOpen={editPreviewOpen}
          onDraftChanged={onEditDraftChanged}
          onCancel={onEditCancel}
          onSubmit={onApproveWithEdits}
          onPreviewStart={onPreviewEditsAndStart}
        />
      )}

      {itemError && (
        <div className="mt-2">
          <Problem error={itemError} />
        </div>
      )}

      {item.status === "approved" && typeof item.task_id === "number" && (
        <div className="mt-3 grid gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Link to="/work" search={{ task: item.task_id }} className="btn no-underline">
              Open task #{item.task_id}
            </Link>
            {itemStart && (
              <span className="inline-flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-muted">Approved start:</span>
                <span className={planStartChip(itemStart.state)}>
                  {planStartStateLabel(itemStart.state)}
                </span>
                {itemStart.state_reason && itemStart.state_reason !== itemStart.state && (
                  <span className="text-muted">
                    (<Words>{planStartReasonLabel(itemStart.state_reason)}</Words>)
                  </span>
                )}
                {startRunId && (
                  <Link to="/runs/$id" params={{ id: startRunId }} className="font-mono">
                    Run {startRunId}
                  </Link>
                )}
              </span>
            )}
            {showStartThisTask && startAccess.allowed && startSearch && (
              <Link
                to="/agents"
                search={startSearch}
                className="btn btn-primary no-underline"
              >
                Start this task
              </Link>
            )}
            {showStartThisTask && !startAccess.allowed && startAccess.reason !== "loading" && (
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
          {startRefusal && (
            <RefusalNotice
              id={`start-denied-${item.index}`}
              message={startRefusal.message}
              technicalDetails={startRefusal.technicalDetails}
              compact
            />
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
  showPlanStart,
  canPlanStart,
  previewLoading,
  previewOpen,
  onDraftChanged,
  onCancel,
  onSubmit,
  onPreviewStart,
}: {
  item: ProposalItem;
  busy: boolean;
  canDecide: boolean;
  showPlanStart: boolean;
  canPlanStart: boolean;
  previewLoading: boolean;
  previewOpen: boolean;
  onDraftChanged: () => void;
  onCancel: () => void;
  onSubmit: (edits: NonNullable<ProposalDecisionInput["edits"]>) => void;
  onPreviewStart: (edits: NonNullable<ProposalDecisionInput["edits"]>) => void;
}) {
  const [draft, setDraft] = useState<ProposalItemEditDraft>(() => draftFromProposalItem(item));
  const [error, setError] = useState<string | null>(null);
  const [previewClearedNote, setPreviewClearedNote] = useState(false);

  function updateDraft(patch: Partial<ProposalItemEditDraft>) {
    setDraft((d) => ({ ...d, ...patch }));
    if (previewOpen) {
      onDraftChanged();
      setPreviewClearedNote(true);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const res = buildProposalItemEdits(item, draft);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setError(null);
    setPreviewClearedNote(false);
    onSubmit(res.edits);
  }

  function handlePreviewStartClick() {
    const res = buildProposalItemEdits(item, draft);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setError(null);
    setPreviewClearedNote(false);
    onPreviewStart(res.edits);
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
            onChange={(e) => updateDraft({ title: e.target.value })}
          />
        </label>
        <label className="grid gap-1">
          <span className="text-xs text-muted">Priority</span>
          <select
            className="field"
            value={draft.priority}
            disabled={busy}
            onChange={(e) => updateDraft({ priority: e.target.value })}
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
          onChange={(e) => updateDraft({ notes: e.target.value })}
        />
      </label>

      <label className="flex items-center gap-2 text-xs">
        <input
          type="checkbox"
          checked={draft.hasPlannedRun}
          disabled={busy}
          onChange={(e) => updateDraft({ hasPlannedRun: e.target.checked })}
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
              onChange={(e) => updateDraft({ agent: e.target.value })}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-xs text-muted">Computer</span>
            <input
              type="text"
              className="field"
              value={draft.node}
              disabled={busy}
              onChange={(e) => updateDraft({ node: e.target.value })}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-xs text-muted">Backend</span>
            <select
              className="field"
              value={draft.backend}
              disabled={busy}
              onChange={(e) => updateDraft({ backend: e.target.value })}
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
              onChange={(e) => updateDraft({ cwd: e.target.value })}
            />
          </label>
          <label className="grid gap-1">
            <span className="text-xs text-muted">
              Time limit (minutes, 1-{MAX_PLANNED_RUN_TIMEOUT_MIN})
            </span>
            <input
              type="text"
              inputMode="numeric"
              className="field"
              value={draft.timeoutText}
              disabled={busy}
              onChange={(e) => updateDraft({ timeoutText: e.target.value })}
            />
          </label>
        </div>
      )}

      {previewClearedNote && (
        <p role="status" className="m-0 text-xs text-warn">
          Preview cleared after editing — click Preview start with edits to preview the updated
          changes.
        </p>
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
        {showPlanStart && draft.hasPlannedRun && (
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canPlanStart || previewLoading}
            onClick={handlePreviewStartClick}
          >
            {previewLoading ? "Loading preview…" : "Preview start with edits"}
          </button>
        )}
        <button type="button" className="btn" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
