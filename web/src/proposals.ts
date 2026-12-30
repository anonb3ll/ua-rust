/**
 * Proposed plans (`work_proposal_*` via `coordination_manage`, task #3490 B1):
 * read queries, decision mutation, edit validation, and Start pre-fill helpers.
 */
import { queryOptions } from "@tanstack/react-query";
import { isSafeAbsolutePosixPath, normalizePosixPath } from "./agents";
import { callTool, type Session } from "./api";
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
export const DEFAULT_PLANNED_RUN_TIMEOUT_S = 3600;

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

export interface WorkProposalDetail extends WorkProposalSummary {
  items: ProposalItem[];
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
): Promise<WorkProposalDecideResponse> {
  return callTool<WorkProposalDecideResponse>("coordination_manage", {
    action: "work_proposal_decide",
    params: { proposal_id: proposalId, decisions },
  });
}

type SessionWithProfile = Session & {
  profile?: string;
  enforce_profile?: boolean;
};

/**
 * Whether the signed-in browser session is eligible to approve or reject
 * proposed plans (`work_proposal_decide`: verified hub owner in `default`,
 * with a profile that allows the action).
 */
export function getProposalDecideAccess(
  session: SessionWithProfile | null | undefined,
): ProposalDecideAccess {
  if (!session) {
    return { allowed: false, loading: true, message: null };
  }
  const orgId = (session.org_id ?? "default").trim() || "default";
  if (session.verified === false || (session.kind && session.kind !== "human")) {
    return {
      allowed: false,
      loading: false,
      message:
        "Only a verified hub owner in the default organization can approve or reject proposed plans.",
    };
  }
  if (orgId !== "default" || session.hub_owner === false) {
    return {
      allowed: false,
      loading: false,
      message:
        "Only the verified hub owner in the default organization can approve or reject proposed plans.",
    };
  }
  const profile = session.profile?.trim().toLowerCase() ?? "";
  if (session.enforce_profile !== false && profile && NON_DECIDER_PROFILES.has(profile)) {
    const owner = session.identity?.trim() || "operator";
    return {
      allowed: false,
      loading: false,
      message: `Your current profile (${profile}) does not include approving proposed plans (work_proposal_decide). Set [profiles] ${owner} = "coordinator" in config.toml and restart the hub.`,
    };
  }
  return { allowed: true, loading: false, message: null };
}

/** Human-readable run time limit (e.g. "3 min (180 s)" or "45 s"). */
export function formatTimeoutLimit(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return `${seconds} s`;
  if (seconds < 60) return `${seconds} s`;
  const mins = Math.floor(seconds / 60);
  const rem = seconds % 60;
  if (rem === 0) return `${mins} min (${seconds} s)`;
  return `${mins} min ${rem} s (${seconds} s)`;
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
    timeoutText: pr ? String(pr.timeout_s) : String(DEFAULT_PLANNED_RUN_TIMEOUT_S),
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
    if (!node) return { ok: false, error: "Planned run computer (node) is required." };
    if (!backend) return { ok: false, error: "Planned run backend is required." };
    if (!isSafeAbsolutePosixPath(rawCwd)) {
      return {
        ok: false,
        error: "Planned run folder must be a safe absolute path starting with '/' (no '.' or '..').",
      };
    }
    const cwd = normalizePosixPath(rawCwd);
    const parsedTimeout = parseCanonicalPositiveInt(draft.timeoutText);
    if (parsedTimeout === null || parsedTimeout > MAX_PLANNED_RUN_TIMEOUT_S) {
      return {
        ok: false,
        error: `Planned run time limit must be a whole number of seconds between 1 and ${MAX_PLANNED_RUN_TIMEOUT_S}.`,
      };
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
