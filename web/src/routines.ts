/** Read-only routine list query through `routine_list`. */
import { queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";

/** Matches `RECENT_FIRES` in `crates/ua-server/src/ui/runs.rs`. */
export const RECENT_FIRES = 5;

export interface RoutineFireRow {
  id: number;
  fire_key?: string | null;
  scheduled_for?: string | null;
  status?: string | null;
  reason?: string | null;
  subject_key?: string | null;
  task_id?: number | string | null;
  created_at?: string | null;
  window_start?: string | null;
  gate_matched?: boolean | number | null;
  workflow_run_id?: string | null;
  workflow_status?: string | null;
}

export interface RoutineRow {
  id: number;
  org_id?: string;
  title: string;
  notes?: string | null;
  trigger?: string | null;
  schedule?: string | null;
  lane?: string | null;
  project?: string | null;
  domain?: string | null;
  concurrency?: string | null;
  catch_up?: string | null;
  paused: boolean | number;
  cursor_at?: string | null;
  activity_gate?: string | null;
  activity_gate_scope?: string | null;
  workflow?: string | null;
  workflow_inputs?: unknown;
  owner?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  recent_runs?: RoutineFireRow[];
}

export interface RoutineListResponse {
  routines: RoutineRow[];
}

/** Coerce SQLite `0 | 1` integer or boolean `paused` flag. */
export function isRoutinePaused(routine: Pick<RoutineRow, "paused">): boolean {
  return Boolean(routine.paused);
}

export const routineKeys = {
  all: ["routines"] as const,
};

export function routinesListQuery() {
  return queryOptions({
    queryKey: routineKeys.all,
    queryFn: ({ signal }) =>
      callTool<RoutineListResponse>(
        "routine_list",
        { include_paused: true, recent_runs: RECENT_FIRES },
        signal,
      ),
  });
}
