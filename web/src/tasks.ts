/** Task reads and writes, and the URL state of the Work page. */
import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";

export const STATUSES = ["open", "doing", "waiting_review", "blocked", "done", "cancelled"] as const;
export type Status = (typeof STATUSES)[number];
export const STATUS_LABEL: Record<Status, string> = {
  open: "Backlog",
  doing: "Doing",
  waiting_review: "In review",
  blocked: "Blocked",
  done: "Done",
  cancelled: "Cancelled",
};
export const PRIORITIES = ["high", "med", "low"] as const;
export type Priority = (typeof PRIORITIES)[number];
export const SORTS = ["id", "title", "status", "priority", "project", "claimed_by", "updated_at"] as const;
export type SortKey = (typeof SORTS)[number];

/** A compact `task_list` row; only the fields this page shows. */
export interface Task {
  id: number;
  title: string;
  status: Status;
  priority: Priority;
  project: string;
  lane: string;
  claimed_by: string | null;
  updated_at: string;
  waiting_on: string | null;
}

export interface TaskPage {
  tasks: Task[];
  truncated: boolean;
  next_cursor: string | null;
}

export interface Comment {
  id: number;
  author: string;
  body: string;
  created_at: string;
}

export interface Dependency {
  id: number;
  depends_on_task_id: number;
}

/** Everything the Work page keeps in the URL. Absent means the default. */
export interface WorkSearch {
  status?: Status | "all";
  project?: string;
  priority?: Priority;
  q?: string;
  view?: "board";
  sort?: SortKey;
  desc?: boolean;
  task?: number;
}

const oneOf = <T extends string>(options: readonly T[], v: unknown): T | undefined =>
  options.find((o) => o === v);
// The router reads `?q=42` as a number, so accept both.
const text = (v: unknown): string | undefined =>
  (typeof v === "string" || typeof v === "number") && String(v).trim() !== "" ? String(v) : undefined;

/** Drop anything unknown, so an edited or old link still opens the page. */
export function parseWorkSearch(raw: Record<string, unknown>): WorkSearch {
  const task = Number(raw.task);
  const out: WorkSearch = {
    status: raw.status === "all" ? "all" : oneOf(STATUSES, raw.status),
    project: text(raw.project),
    priority: oneOf(PRIORITIES, raw.priority),
    q: text(raw.q),
    view: raw.view === "board" ? "board" : undefined,
    sort: oneOf(SORTS, raw.sort),
    desc: raw.desc === true ? true : undefined,
    task: Number.isSafeInteger(task) && task > 0 ? task : undefined,
  };
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined));
}

const PAGE = 200;
/** `task_list` caps a ranked search at 100 rows and gives it no cursor. */
const SEARCH_PAGE = 100;

/** `task_list` arguments for the filters; no status means unfinished work. */
export function listArgs(s: WorkSearch, cursor: string | null): Record<string, unknown> {
  return {
    status: s.status ?? "unfinished",
    fields: "compact",
    limit: s.q ? SEARCH_PAGE : PAGE,
    ...(s.project && { project: s.project }),
    ...(s.priority && { priority: s.priority }),
    ...(s.q && { query: s.q }),
    ...(cursor && !s.q && { cursor }),
  };
}

export const taskKeys = {
  all: ["tasks"] as const,
  list: (s: WorkSearch) => ["tasks", "list", s.status, s.project, s.priority, s.q] as const,
  detail: (id: number) => ["tasks", "detail", id] as const,
};

export const taskListQuery = (s: WorkSearch) =>
  infiniteQueryOptions({
    queryKey: taskKeys.list(s),
    queryFn: ({ pageParam, signal }) => callTool<TaskPage>("task_list", listArgs(s, pageParam), signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });

export interface TaskDetail {
  task: Pick<Task, "id" | "title" | "status" | "priority" | "project" | "lane" | "claimed_by" | "updated_at"> & {
    notes: string | null;
    evidence_ref: string | null;
  };
}

/** `session_packet` is the read that returns one task with its notes. */
export const taskDetailQuery = (id: number) =>
  queryOptions({
    queryKey: [...taskKeys.detail(id), "packet"],
    queryFn: ({ signal }) => callTool<TaskDetail>("session_packet", { task_id: id }, signal),
  });

export const commentsQuery = (id: number) =>
  queryOptions({
    queryKey: [...taskKeys.detail(id), "comments"],
    queryFn: ({ signal }) =>
      callTool<{ comments: Comment[] }>("task_comment", { action: "list", params: { task_id: id } }, signal),
  });

export const dependenciesQuery = (id: number) =>
  queryOptions({
    queryKey: [...taskKeys.detail(id), "dependencies"],
    queryFn: ({ signal }) => callTool<{ dependencies: Dependency[] }>("dependency_list", { task_id: id }, signal),
  });

export const addComment = (id: number, body: string) =>
  callTool("task_comment", { action: "append", params: { task_id: id, body } });

export const setStatus = (id: number, status: Status) => callTool("task_update", { id, status });
