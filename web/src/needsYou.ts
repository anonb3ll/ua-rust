/** What waits on the signed-in person: approvals, questions and tasks in one list. */
import { queryOptions } from "@tanstack/react-query";
import { approvalKeys } from "./approvals";
import { ApiError, callTool } from "./api";

export interface QuestionOption {
  key: string;
  label: string;
  effect?: string | null;
}

export interface Question {
  question_id: string;
  asked_by: string;
  task_id?: number | null;
  question: string;
  why: string;
  options: QuestionOption[];
  recommended?: string | null;
  needs_go?: boolean;
  default_option?: string | null;
  default_after?: string | null;
}

export interface NeedsYouRow {
  kind: "approval" | "question" | "task" | "plan";
  id: number | string;
  title: string;
  from?: string | null;
  why?: string | null;
  recommendation?: string | null;
  blocks?: string | null;
  minutes?: number | null;
  created_at: string;
  link: string;
  status?: string | null;
  evidence_ref?: string | null;
  waiting_review_run_id?: string | null;
  review_generation?: number | null;
  reviewer_label?: string | null;
  task_run_index?: number | null;
  task_run_count?: number | null;
  pending_items?: number | null;
  total_items?: number | null;
  question?: Question;
}

export interface TaskReviewAcceptResult {
  ok: boolean;
  task_id: number;
  run_id: string;
  status: string;
  review_generation: number;
  completed_at: string;
}

export interface TaskReviewSendBackResult {
  ok: boolean;
  task_id: number;
  run_id: string;
  status: string;
  review_generation: number;
  next_owner: string;
  comment_id: number;
  message_id: string;
}

export interface NeedsYouSource {
  total?: number;
  shown?: number;
  error?: string;
}

export interface NeedsYouResponse {
  rows: NeedsYouRow[];
  total: number | null;
  complete: boolean;
  sources: Record<string, NeedsYouSource>;
}

export interface AnswerResult {
  delivered?: { to_agent?: string | null } | null;
  not_delivered?: string;
}

/** Under the approvals key, so a decision made on this page refreshes the queue too. */
export const needsYouKey = [...approvalKeys.all, "needs-you"] as const;

async function fetchNeedsYou(signal?: AbortSignal): Promise<NeedsYouResponse> {
  const v = await callTool<NeedsYouResponse>("coordination_manage", { action: "needs_you", params: {} }, signal);
  // An unreadable queue is an error of its own; it must not take the approvals below it down.
  if (!Array.isArray(v.rows)) throw new ApiError(502, "the hub's answer has no list");
  return v;
}

/**
 * Refusals of the person's role or access profile. The answer stays the same
 * until an administrator changes one, and nothing here waits for such a person.
 */
const NO_QUEUE = new Set(["role_read_only", "organization_suspended", "profile_denied", "action_denied"]);

export const hasNoQueue = (error: unknown): boolean =>
  error instanceof ApiError && error.reasonCode !== undefined && NO_QUEUE.has(error.reasonCode);

export function noQueueMessage(error: unknown): string | null {
  if (!hasNoQueue(error) || !(error instanceof ApiError)) return null;
  if (error.reasonCode === "organization_suspended") {
    return "This organization is suspended, so what waits for you cannot be loaded.";
  }
  return "Your access to this organization does not include answering questions, reviewing tasks, or deciding approvals and plans, so nothing waits for you here.";
}

export function joinNames(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  const last = names[names.length - 1] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${last}`;
}

export const needsYouQuery = (pollMs: number | false = false) =>
  queryOptions({
    queryKey: needsYouKey,
    queryFn: ({ signal }) => fetchNeedsYou(signal),
    refetchInterval: (query) => (hasNoQueue(query.state.error) ? false : pollMs),
  });

export function answerQuestion(vars: { id: string; option?: string; text?: string }): Promise<AnswerResult> {
  const params: Record<string, unknown> = { question_id: vars.id };
  if (vars.option) params.option = vars.option;
  const text = vars.text?.trim();
  if (text) params.text = text;
  return callTool<AnswerResult>("coordination_manage", { action: "question_answer", params });
}

export function acceptTaskReview(vars: {
  task_id: number;
  run_id: string;
  review_generation: number;
}): Promise<TaskReviewAcceptResult> {
  return callTool<TaskReviewAcceptResult>("coordination_manage", {
    action: "task_review_accept",
    params: vars,
  });
}

export function sendBackTaskReview(vars: {
  task_id: number;
  run_id: string;
  review_generation: number;
  note: string;
}): Promise<TaskReviewSendBackResult> {
  return callTool<TaskReviewSendBackResult>("coordination_manage", {
    action: "task_review_send_back",
    params: vars,
  });
}
