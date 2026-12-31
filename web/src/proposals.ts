/**
 * Proposed plans (`work_proposal_*` via `coordination_manage`, task #3490 B1):
 * read queries, decision mutation, edit validation, and Start pre-fill helpers.
 */
import { queryOptions } from "@tanstack/react-query";
import {
  isSafeAbsolutePosixPath,
  normalizePosixPath,
  type StartAccess,
} from "./agents";
import { callTool, profileCapabilityHint, type Session, sessionHasCapability } from "./api";
import { COORD_PAGE_SIZE, parseCanonicalPositiveInt } from "./coord";

/** Matches hub-generated work proposal ids (`wp_` + 12 lowercase hex chars). */
export const WORK_PROPOSAL_ID_RE = /^wp_[0-9a-f]{12}$/;

export function isWorkProposalId(id: string): boolean {
  return WORK_PROPOSAL_ID_RE.test(id.trim());
}

export const PROPOSAL_STATUSES = [
  "pending",
  "approving",
  "approved",
  "rejected",
  "withdrawn",
  "all",
] as const;
export type ProposalStatusFilter = (typeof PROPOSAL_STATUSES)[number];

/** Plain-English label for a proposal or item status (`approving` = interrupted legacy approval). */
export function proposalStatusLabel(status: string): string {
  if (status === "approving") return "approval did not finish";
  return status;
}

/** Agent backends accepted by `work_proposal_file` / `_decide` (matches hub `NODE_BACKENDS`, excluding internal `acceptance` and `command`). */
export const PROPOSAL_BACKENDS = [
  "agy",
  "codex",
  "claude",
  "pi",
  "cursor",
  "copilot",
  "devin",
  "agy-interactive",
  "acp:gemini",
  "acp:codex",
  "acp:claude",
  "acp:copilot",
  "acp:cursor",
  "acp:opencode",
] as const;

/** Built-in profiles that do not allow `coordination_manage(action="work_proposal_decide")`. */
const NON_DECIDER_PROFILES = new Set([
  "research",
  "reviewer",
  "public",
  "remote-assistant",
  "remote-vault-curator",
  "acp-session",
]);

export const MAX_PROPOSAL_TITLE = 200;
export const MAX_PROPOSAL_NOTES = 8000;
export const MAX_PLANNED_RUN_TIMEOUT_S = 21_600;
export const MAX_PLANNED_RUN_TIMEOUT_MIN = MAX_PLANNED_RUN_TIMEOUT_S / 60;
export const DEFAULT_PLANNED_RUN_TIMEOUT_S = 3600;
export const MAX_PLAN_STARTS = 10;
export const DEFAULT_PLAN_START_HOURS = 8;
export const MAX_PLAN_START_HOURS = 24;
export const MAX_STOP_REASON_LEN = 500;

const PLAN_START_STATE_LABELS = new Map<string, string>([
  ["active", "Ready to start"],
  ["spent", "Started"],
  ["stopped", "Stopped"],
  ["expired", "Expired"],
  ["void", "Cancelled: something changed"],
]);

/** Plain-English label for an approved start state. */
export function planStartStateLabel(state: string): string {
  return PLAN_START_STATE_LABELS.get(state) ?? state;
}

const PLAN_START_REASON_LABELS = new Map<string, string>([
  ["stopped", "stopped"],
  ["expired", "expired"],
  ["approval_revoked", "approval was revoked"],
  ["approval_denied", "approval was denied"],
  ["approval_expired", "approval expired"],
  ["approval_consumed", "approval was already used"],
  ["approval_pending", "approval is still pending"],
  ["approval_missing", "approval was not found"],
  ["approval_unreadable", "approval could not be read"],
  ["switched_off", "plan starts were switched off"],
  ["policy_changed", "policy changed"],
  ["policy_uncaptured", "policy could not be verified"],
  ["approver_not_owner", "approver is no longer the owner"],
  ["lead_changed", "plan lead changed or is unavailable"],
  ["worker_changed", "agent changed or is unavailable"],
  ["contract_changed", "task details changed"],
  ["plan_changed", "plan changed"],
  ["task_missing", "task was not found"],
  ["task_closed", "task was closed or parked"],
  ["task_folder_changed", "task folder changed"],
  ["task_owner_changed", "task owner changed"],
  ["task_already_started", "task was already started"],
  ["node_missing", "computer is no longer registered"],
  ["node_changed", "computer settings changed"],
  ["run_changed", "what would run changed"],
  ["run_cancelled", "the run was cancelled before it began"],
  ["wait_expired", "the run waited too long to begin"],
]);

/** Plain-English label for known start state reasons, leaving unknown reasons as they came. */
export function planStartReasonLabel(reason: string): string {
  const known = PLAN_START_REASON_LABELS.get(reason);
  if (known) return known;
  if (reason.startsWith("run_changed (") && reason.endsWith(")")) {
    const inner = reason.slice("run_changed (".length, -1).trim();
    return inner ? `what would run changed (${inner})` : "what would run changed";
  }
  return reason;
}

/** Format an ISO timestamp in the reader's local time, falling back to the raw value if unreadable. */
export function formatLocalDateTime(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString();
}

export interface ProposalScope {
  repo?: string | null;
  files?: string[];
}

export interface ProposalPlannedRun {
  agent: string;
  node: string;
  backend: string;
  cwd: string;
  timeout_s: number;
}

export interface ProposalItem {
  index: number;
  title: string;
  notes: string;
  scope?: ProposalScope | null;
  priority: string;
  planned_run?: ProposalPlannedRun | null;
  status: string;
  filed_digest: string;
  contract_digest: string;
  edited: boolean;
  approving_by?: string | null;
  approving_at?: string | null;
  decided_by?: string | null;
  decided_at?: string | null;
  task_id?: number | null;
  /** The task's status now; absent before approval and on older hubs. */
  task_status?: string | null;
}

export interface WorkProposalSummary {
  id: string;
  title: string;
  goal?: string | null;
  proposer: string;
  status: string;
  reporting_mode: string;
  created_at: string;
  updated_at: string;
  withdrawn_at?: string | null;
  item_counts?: Record<string, number>;
}

export interface PlanStartArgs {
  task_id?: number;
  agent?: string;
  node?: string;
  backend?: string;
  node_cwd?: string;
  node_timeout_s?: number;
  lease_seconds?: number;
  review_on_finish?: boolean;
  reviewer_user_id?: string;
}

export interface PlanStartRow {
  index: number;
  task_id: number;
  approval_id: number;
  lead: string;
  agent: string;
  node: string;
  state: string;
  state_reason?: string | null;
  run_id?: string | null;
  expires_at: string;
  start_args?: PlanStartArgs | null;
}

export interface PlanStartPreviewItem {
  index: number;
  title: string;
  agent: string;
  agent_id?: string;
  node: string;
  node_id?: string;
  backend: string;
  cwd: string;
  cwd_realpath?: string | null;
  timeout_s: number;
  contract_digest: string;
  launch_digest: string;
  prompt: string;
}

export interface PlanStartPreview {
  proposal_id: string;
  lead: string;
  lead_agent_id?: string;
  approver: string;
  approver_user_id?: string;
  valid_hours: number;
  lease_seconds: number;
  max_live_per_plan: number;
  review: string;
  policy_digest?: string;
  preview_sha256: string;
  starts: PlanStartPreviewItem[];
}

export interface WorkProposalStartPreviewResponse {
  preview: PlanStartPreview;
}

export interface WorkProposalStartsArg {
  expected_preview_sha256: string;
  valid_hours?: number;
}

export interface StoppedRunRef {
  task_id: number;
  run_id: string;
}

export interface WorkProposalStartsStopResponse {
  ok: boolean;
  proposal_id: string;
  stopped_tasks: number[];
  cancelled: StoppedRunRef[];
  running: StoppedRunRef[];
  starts: PlanStartRow[];
}

export interface WorkProposalDetail extends WorkProposalSummary {
  items: ProposalItem[];
  starts?: PlanStartRow[];
}

export interface WorkProposalListResponse {
  proposals?: WorkProposalSummary[];
}

export interface WorkProposalGetResponse {
  proposal?: WorkProposalDetail | null;
}

export interface ProposalItemEdits {
  title?: string;
  notes?: string;
  priority?: string;
  planned_run?: {
    agent: string;
    node: string;
    backend: string;
    cwd: string;
    timeout_s: number;
  };
  clear_planned_run?: boolean;
}

export interface ProposalDecisionInput {
  index: number;
  approve: boolean;
  edits?: ProposalItemEdits;
}

export interface WorkProposalDecideResponse {
  ok: boolean;
  proposal: WorkProposalDetail;
}

export interface ProposalDecideAccess {
  allowed: boolean;
  loading: boolean;
  message: string | null;
  technicalDetails: string | null;
}

export interface PlanStartAccess {
  /** True only when the hub enabled `plan_start_approval_enabled`. */
  visible: boolean;
  allowed: boolean;
  loading: boolean;
  message: string | null;
  technicalDetails: string | null;
}

export interface RefusalCopy {
  message: string;
  technicalDetails: string | null;
}

export interface ProposalItemEditDraft {
  title: string;
  notes: string;
  priority: string;
  hasPlannedRun: boolean;
  agent: string;
  node: string;
  backend: string;
  cwd: string;
  timeoutText: string;
}

export const proposalKeys = {
  all: ["proposals"] as const,
  list: (status: ProposalStatusFilter) => ["proposals", "list", status] as const,
  detail: (id: string) => ["proposals", "detail", id] as const,
};

export function workProposalListQuery(status: ProposalStatusFilter) {
  return queryOptions({
    queryKey: proposalKeys.list(status),
    queryFn: ({ signal }) => {
      const params: Record<string, unknown> = { limit: COORD_PAGE_SIZE };
      if (status !== "all") params.status = status;
      return callTool<WorkProposalListResponse>(
        "coordination_manage",
        { action: "work_proposal_list", params },
        signal,
      );
    },
  });
}

export function workProposalDetailQuery(proposalId: string) {
  const trimmed = proposalId.trim();
  return queryOptions({
    queryKey: proposalKeys.detail(trimmed),
    queryFn: ({ signal }) =>
      callTool<WorkProposalGetResponse>(
        "coordination_manage",
        { action: "work_proposal_get", params: { proposal_id: trimmed } },
        signal,
      ),
  });
}

export function decideWorkProposal(
  proposalId: string,
  decisions: ProposalDecisionInput[],
  starts?: WorkProposalStartsArg,
): Promise<WorkProposalDecideResponse> {
  const params: Record<string, unknown> = { proposal_id: proposalId, decisions };
  if (starts) params.starts = starts;
  return callTool<WorkProposalDecideResponse>("coordination_manage", {
    action: "work_proposal_decide",
    params,
  });
}

export function previewWorkProposalStarts(
  proposalId: string,
  decisions: ProposalDecisionInput[],
  validHours?: number,
): Promise<WorkProposalStartPreviewResponse> {
  const params: Record<string, unknown> = { proposal_id: proposalId, decisions };
  if (typeof validHours === "number") params.valid_hours = validHours;
  return callTool<WorkProposalStartPreviewResponse>("coordination_manage", {
    action: "work_proposal_start_preview",
    params,
  });
}

export function stopWorkProposalStarts(
  proposalId: string,
  reason?: string,
): Promise<WorkProposalStartsStopResponse> {
  const params: Record<string, unknown> = { proposal_id: proposalId };
  const trimmed = reason?.trim();
  if (trimmed) params.reason = trimmed;
  return callTool<WorkProposalStartsStopResponse>("coordination_manage", {
    action: "work_proposal_starts_stop",
    params,
  });
}

/**
 * Whether the signed-in browser session is eligible to approve or reject
 * proposed plans (`work_proposal_decide`: verified hub owner in `default`,
 * with a profile that allows the action).
 */
export function getProposalDecideAccess(
  session: Session | null | undefined,
): ProposalDecideAccess {
  if (!session) {
    return { allowed: false, loading: true, message: null, technicalDetails: null };
  }
  const orgId = (session.org_id ?? "default").trim() || "default";
  if (session.verified === false || (session.kind && session.kind !== "human")) {
    return {
      allowed: false,
      loading: false,
      message: "Sign in as the hub owner in the default organization to approve or reject this plan.",
      technicalDetails: null,
    };
  }
  if (orgId !== "default" || session.hub_owner === false) {
    return {
      allowed: false,
      loading: false,
      message: "Sign in as the hub owner in the default organization to approve or reject this plan.",
      technicalDetails: null,
    };
  }
  if (session.ui_capabilities?.work_proposal_decide === false) {
    const isDefaultOwner = orgId === "default" && session.hub_owner === true;
    return {
      allowed: false,
      loading: false,
      message: isDefaultOwner
        ? "Switch your account to the coordinator profile and restart the hub to approve or reject plans."
        : "Ask an organization owner to give your account permission to approve or reject plans.",
      technicalDetails: profileCapabilityHint(session, "approving proposed plans", [
        "work_proposal_decide",
      ]),
    };
  }
  const profile = session.profile?.trim().toLowerCase() ?? "";
  if (session.enforce_profile !== false && profile && NON_DECIDER_PROFILES.has(profile)) {
    const owner = session.identity?.trim() || "operator";
    return {
      allowed: false,
      loading: false,
      message:
        "Switch your account to the coordinator profile and restart the hub to approve or reject plans.",
      technicalDetails: `Your current profile (${profile}) does not include approving proposed plans (work_proposal_decide). Set [profiles] ${owner} = "coordinator" in config.toml and restart the hub.`,
    };
  }
  return { allowed: true, loading: false, message: null, technicalDetails: null };
}

/**
 * Whether the signed-in browser session should see and use "Approve and start"
 * (`#3491`). The control is hidden whenever `plan_start_approval_enabled` is
 * off or absent.
 */
export function getPlanStartAccess(session: Session | null | undefined): PlanStartAccess {
  if (!session) {
    return { visible: false, allowed: false, loading: true, message: null, technicalDetails: null };
  }
  if (session.plan_start_approval_enabled !== true) {
    return { visible: false, allowed: false, loading: false, message: null, technicalDetails: null };
  }
  const decide = getProposalDecideAccess(session);
  if (!decide.allowed) {
    return {
      visible: true,
      allowed: false,
      loading: false,
      message: decide.message,
      technicalDetails: decide.technicalDetails,
    };
  }
  const orgId = (session.org_id ?? "default").trim() || "default";
  if (
    session.auth !== "cookie" ||
    session.hub_owner !== true ||
    orgId !== "default" ||
    session.enforce_profile === false
  ) {
    return {
      visible: true,
      allowed: false,
      loading: false,
      message:
        "Sign in to the Control Center as the hub owner with profile checks turned on to use Approve and start.",
      technicalDetails:
        "Approve and start requires a cookie browser session for a verified hub owner in the default organization with enforce_profile enabled.",
    };
  }
  if (!sessionHasCapability(session, "approval_resolve")) {
    return {
      visible: true,
      allowed: false,
      loading: false,
      message:
        "Switch your account to the coordinator profile and restart the hub to use Approve and start.",
      technicalDetails: profileCapabilityHint(session, "Approve and start", ["approval_resolve"]),
    };
  }
  return { visible: true, allowed: true, loading: false, message: null, technicalDetails: null };
}

/** Plain-English refusal for the per-task Start button, with any setting or tool detail separated. */
export function formatStartTaskRefusal(startAccess: StartAccess): RefusalCopy | null {
  if (startAccess.allowed || startAccess.reason === "loading" || !startAccess.message) {
    return null;
  }
  switch (startAccess.reason) {
    case "profile_denied": {
      const askOwner = startAccess.message.includes("Ask an organization owner");
      return {
        message: askOwner
          ? "Ask an organization owner to give your account permission to start tasks."
          : "Switch your account to the coordinator profile and restart the hub to start tasks from here.",
        technicalDetails: startAccess.message,
      };
    }
    case "config_disabled":
      return {
        message:
          "Ask another person to approve starting this task, or turn on owner self-approval in hub settings.",
        technicalDetails:
          "One-click owner self-approval (approval_owner_dispatch_self_approve_enabled) is turned off.",
      };
    case "unverified":
      return {
        message:
          "Sign in to the Control Center as the hub owner to start this task yourself, or ask another person to approve it.",
        technicalDetails: null,
      };
    case "not_hub_owner":
    case "not_org_owner":
      return {
        message: "Ask an owner to start this task or approve starting it.",
        technicalDetails: null,
      };
  }
}

/** Human-readable run time limit in minutes (e.g. "3 minutes", "1 minute 30 seconds", or "45 seconds"). */
export function formatTimeoutLimit(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return `${seconds} seconds`;
  if (seconds < 60) return `${seconds} ${seconds === 1 ? "second" : "seconds"}`;
  const mins = Math.floor(seconds / 60);
  const rem = seconds % 60;
  const minWord = mins === 1 ? "minute" : "minutes";
  if (rem === 0) return `${mins} ${minWord}`;
  const secWord = rem === 1 ? "second" : "seconds";
  return `${mins} ${minWord} ${rem} ${secWord}`;
}

function formatMinutesForDraft(seconds: number): string {
  if (seconds % 60 === 0) return String(seconds / 60);
  return String(Number((seconds / 60).toFixed(2)));
}

/** Build `/agents` search params that pre-fill the Start form for an approved item. */
export function buildStartFromPlanSearch(item: ProposalItem): Record<string, string | number> | null {
  const pr = item.planned_run;
  if (!pr || typeof item.task_id !== "number" || item.task_id <= 0) return null;
  return {
    start_agent: pr.agent,
    start_task: item.task_id,
    start_node: pr.node,
    start_backend: pr.backend,
    start_cwd: pr.cwd,
    start_timeout: pr.timeout_s,
  };
}

/** Find the approved start row matching a proposal item, if any. */
export function findPlanStartForItem(
  starts: readonly PlanStartRow[] | undefined,
  item: ProposalItem,
): PlanStartRow | null {
  if (!starts || starts.length === 0) return null;
  const byIndex = starts.find((s) => s.index === item.index);
  if (byIndex) return byIndex;
  if (typeof item.task_id === "number") {
    return starts.find((s) => s.task_id === item.task_id) ?? null;
  }
  return null;
}

/**
 * Whether an approved start ended before any work began, so the task card
 * should offer manual "Start this task" again. The hub only stops a start whose
 * run was still queued, so a stopped start with a run id never began either.
 */
export function isPlanStartEndedBeforeWork(start: PlanStartRow): boolean {
  return start.state === "stopped" || start.state === "expired" || start.state === "void";
}

/**
 * Whether the card offers manual "Start this task": the item has a planned run
 * and an unfinished task, and no approved start is waiting or has begun work.
 */
export function offersManualStart(item: ProposalItem, start: PlanStartRow | null): boolean {
  if (!buildStartFromPlanSearch(item)) return false;
  if (item.task_status && item.task_status !== "open" && item.task_status !== "doing") return false;
  return !start || isPlanStartEndedBeforeWork(start);
}

export function draftFromProposalItem(item: ProposalItem): ProposalItemEditDraft {
  const pr = item.planned_run;
  return {
    title: item.title,
    notes: item.notes ?? "",
    priority: item.priority || "med",
    hasPlannedRun: Boolean(pr),
    agent: pr?.agent ?? "",
    node: pr?.node ?? "",
    backend: pr?.backend ?? "agy",
    cwd: pr?.cwd ?? "",
    timeoutText: formatMinutesForDraft(pr ? pr.timeout_s : DEFAULT_PLANNED_RUN_TIMEOUT_S),
  };
}

/**
 * Validate an item edit draft and produce the minimal `ProposalItemEdits`
 * payload (or a plain-English validation error string).
 */
export function buildProposalItemEdits(
  original: ProposalItem,
  draft: ProposalItemEditDraft,
): { ok: true; edits: ProposalItemEdits } | { ok: false; error: string } {
  const title = draft.title.trim();
  if (!title) {
    return { ok: false, error: "Task title cannot be blank." };
  }
  if (Array.from(title).length > MAX_PROPOSAL_TITLE) {
    return { ok: false, error: `Task title must be at most ${MAX_PROPOSAL_TITLE} characters.` };
  }
  if (title.includes("\n") || title.startsWith("#")) {
    return {
      ok: false,
      error: "Task title must be a single line and cannot start with '#'.",
    };
  }
  if (Array.from(draft.notes).length > MAX_PROPOSAL_NOTES) {
    return { ok: false, error: `Task notes must be at most ${MAX_PROPOSAL_NOTES} characters.` };
  }
  const notes = draft.notes.trim();
  const priority = draft.priority;
  if (priority !== "high" && priority !== "med" && priority !== "low") {
    return { ok: false, error: "Priority must be high, med, or low." };
  }

  const edits: ProposalItemEdits = {};
  if (title !== original.title) edits.title = title;
  if (notes !== (original.notes ?? "")) edits.notes = notes;
  if (priority !== original.priority) edits.priority = priority;

  const origPr = original.planned_run ?? null;
  if (draft.hasPlannedRun) {
    const agent = draft.agent.trim();
    const node = draft.node.trim();
    const backend = draft.backend.trim().toLowerCase();
    const rawCwd = draft.cwd.trim();
    if (!agent) return { ok: false, error: "Planned run agent is required." };
    if (!node) return { ok: false, error: "Planned run computer is required." };
    if (!backend) return { ok: false, error: "Planned run backend is required." };
    if (!isSafeAbsolutePosixPath(rawCwd)) {
      return {
        ok: false,
        error: "Planned run folder must be a safe absolute path starting with '/' (no '.' or '..').",
      };
    }
    const cwd = normalizePosixPath(rawCwd);
    let parsedTimeout: number;
    if (
      origPr &&
      origPr.timeout_s % 60 !== 0 &&
      draft.timeoutText.trim() === formatMinutesForDraft(origPr.timeout_s)
    ) {
      parsedTimeout = origPr.timeout_s;
    } else {
      const parsedMinutes = parseCanonicalPositiveInt(draft.timeoutText);
      if (parsedMinutes === null || parsedMinutes > MAX_PLANNED_RUN_TIMEOUT_MIN) {
        return {
          ok: false,
          error: `Planned run time limit must be a whole number of minutes between 1 and ${MAX_PLANNED_RUN_TIMEOUT_MIN}.`,
        };
      }
      parsedTimeout = parsedMinutes * 60;
    }
    const changed =
      !origPr ||
      origPr.agent !== agent ||
      origPr.node !== node ||
      origPr.backend !== backend ||
      origPr.cwd !== cwd ||
      origPr.timeout_s !== parsedTimeout;
    if (changed) {
      edits.planned_run = { agent, node, backend, cwd, timeout_s: parsedTimeout };
    }
  } else if (origPr !== null) {
    edits.clear_planned_run = true;
  }

  if (Object.keys(edits).length === 0) {
    return { ok: false, error: "Make at least one change before saving edits, or click Approve." };
  }
  return { ok: true, edits };
}
