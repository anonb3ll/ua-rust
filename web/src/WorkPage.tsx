import { useInfiniteQuery } from "@tanstack/react-query";
import {
  createColumnHelper,
  createSortedRowModel,
  FlexRender,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  sortFn_text,
  tableFeatures,
  useTable,
} from "@tanstack/react-table";
import { useEffect, useMemo, useRef, useState } from "react";
import { TaskDrawer } from "./TaskDrawer";
import {
  PRIORITIES,
  type SortKey,
  STATUS_LABEL,
  STATUSES,
  type Status,
  type Task,
  taskListQuery,
  type WorkSearch,
} from "./tasks";
import { timeAgo } from "./time";

export type OnSearch = (patch: Partial<WorkSearch>, replace?: boolean) => void;

interface Props {
  search: WorkSearch;
  onSearch: OnSearch;
}

export function WorkPage({ search, onSearch }: Props) {
  const list = useInfiniteQuery(taskListQuery(search));
  const tasks = useMemo(() => {
    // A task that moved between two page reads appears once.
    const byId = new Map(list.data?.pages.flatMap((p) => p.tasks).map((t) => [t.id, t]));
    return [...byId.values()];
  }, [list.data]);
  const searchTruncated = Boolean(search.q && list.data?.pages.at(-1)?.truncated);
  const open = (id: number) => onSearch({ task: id });
  // The drawer closes to the control that opened it.
  const lastTask = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (search.task === undefined && lastTask.current !== undefined) {
      document.getElementById(`task-${lastTask.current}`)?.focus();
    }
    lastTask.current = search.task;
  }, [search.task]);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <h1 className="text-2xl font-semibold">Work</h1>
        <div className="flex gap-2">
          <button
            type="button"
            className="btn aria-pressed:border-accent aria-pressed:text-accent"
            aria-pressed={!search.view}
            onClick={() => onSearch({ view: undefined })}
          >
            List
          </button>
          <button
            type="button"
            className="btn aria-pressed:border-accent aria-pressed:text-accent"
            aria-pressed={search.view === "board"}
            onClick={() => onSearch({ view: "board" })}
          >
            Board
          </button>
          <a className="btn no-underline" href="/ui/work">
            Classic view
          </a>
        </div>
      </div>
      <Filters search={search} onSearch={onSearch} projects={tasks.map((t) => t.project)} />
      {list.isError && (
        <p role="alert" className="my-4 text-danger">
          Could not {tasks.length ? "refresh" : "load"} tasks: {list.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void list.refetch()}>
            Try again
          </button>
        </p>
      )}
      {list.isPending ? (
        <p role="status">Loading tasks…</p>
      ) : tasks.length === 0 ? (
        !list.isError && <p>No tasks match these filters.</p>
      ) : search.view === "board" ? (
        <Board tasks={tasks} status={search.status} onOpen={open} />
      ) : (
        <TaskTable tasks={tasks} search={search} onSearch={onSearch} onOpen={open} />
      )}
      {tasks.length > 0 && (
        <p className="mt-3 flex flex-wrap items-center gap-3 text-sm text-muted">
          {searchTruncated
            ? `The ${tasks.length} best matches are shown. Narrow the search to see others.`
            : `${tasks.length} ${tasks.length === 1 ? "task" : "tasks"} loaded${list.hasNextPage ? "; there are more. Sorting covers loaded tasks only." : "."}`}
          {list.hasNextPage && (
            <button type="button" className="btn" disabled={list.isFetching} onClick={() => void list.fetchNextPage()}>
              {list.isFetchingNextPage ? "Loading…" : "Load more"}
            </button>
          )}
        </p>
      )}
      {search.task !== undefined && (
        <TaskDrawer key={search.task} id={search.task} onClose={() => onSearch({ task: undefined })} onOpen={open} />
      )}
    </>
  );
}

function Filters({ search, onSearch, projects }: Props & { projects: string[] }) {
  const [q, setQ] = useState(search.q ?? "");
  // Back, Forward and links change the URL without touching the box.
  useEffect(() => setQ(search.q ?? ""), [search.q]);
  // Projects seen so far stay listed after one of them is picked.
  const [seen, setSeen] = useState<string[]>([]);
  const all = [...new Set([...seen, ...projects, ...(search.project ? [search.project] : [])])].sort();
  if (all.length !== seen.length) setSeen(all);
  return (
    <form
      role="search"
      className="mb-4 flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        onSearch({ q: q.trim() || undefined });
      }}
    >
      <label className="grid gap-1 text-sm text-muted">
        Search
        <input type="search" className="field w-64" value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      <Select
        label="Status"
        value={search.status}
        empty="Unfinished"
        options={[...STATUSES.map((s) => [s, STATUS_LABEL[s]] as const), ["all", "All"] as const]}
        onChange={(status) => onSearch({ status })}
      />
      <Select
        label="Priority"
        value={search.priority}
        empty="Any"
        options={PRIORITIES.map((p) => [p, p] as const)}
        onChange={(priority) => onSearch({ priority })}
      />
      <Select
        label="Project"
        value={search.project}
        empty="All projects"
        options={all.map((p) => [p, p] as const)}
        onChange={(project) => onSearch({ project })}
      />
      <button type="submit" className="btn btn-primary">
        Search
      </button>
    </form>
  );
}

function Select<T extends string>(props: {
  label: string;
  value: T | undefined;
  empty: string;
  options: readonly (readonly [T, string])[];
  onChange: (v: T | undefined) => void;
}) {
  return (
    <label className="grid gap-1 text-sm text-muted">
      {props.label}
      <select
        className="field"
        value={props.value ?? ""}
        onChange={(e) => props.onChange(props.options.find(([v]) => v === e.target.value)?.[0])}
      >
        <option value="">{props.empty}</option>
        {props.options.map(([v, label]) => (
          <option key={v} value={v}>
            {label}
          </option>
        ))}
      </select>
    </label>
  );
}

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic, text: sortFn_text },
});
const column = createColumnHelper<typeof features, Task>();
const columns = column.columns([
  column.accessor("id", { header: "ID", sortFn: "basic", cell: (c) => `#${c.getValue()}` }),
  column.accessor("title", { header: "Title", sortFn: "text" }),
  column.accessor((t) => STATUSES.indexOf(t.status), {
    id: "status",
    header: "Status",
    sortFn: "basic",
    cell: (c) => STATUS_LABEL[c.row.original.status],
  }),
  column.accessor((t) => PRIORITIES.indexOf(t.priority), {
    id: "priority",
    header: "Priority",
    sortFn: "basic",
    cell: (c) => c.row.original.priority,
  }),
  column.accessor("project", { header: "Project", sortFn: "text" }),
  column.accessor((t) => t.claimed_by ?? "", {
    id: "claimed_by",
    header: "Owner",
    sortFn: "text",
    cell: (c) => c.getValue() || "Unclaimed",
  }),
  column.accessor("updated_at", { header: "Updated", sortFn: "text", cell: (c) => timeAgo(c.getValue()) }),
]);

function TaskTable({ tasks, search, onSearch, onOpen }: Props & { tasks: Task[]; onOpen: (id: number) => void }) {
  const sorting = useMemo(
    () => (search.sort ? [{ id: search.sort, desc: search.desc ?? false }] : []),
    [search.sort, search.desc],
  );
  const table = useTable({ features, columns, data: tasks, state: { sorting }, getRowId: (t) => String(t.id) });
  // Ascending, then descending, then the hub's own order.
  const cycle = (id: SortKey) =>
    onSearch(
      search.sort !== id
        ? { sort: id, desc: undefined }
        : search.desc
          ? { sort: undefined, desc: undefined }
          : { desc: true },
    );
  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-surface" role="region" aria-label="Tasks" tabIndex={0}>
      <table className="w-full text-left text-sm">
        <thead className="border-b border-line text-muted">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((h) => {
                const dir = search.sort === h.column.id ? (search.desc ? "descending" : "ascending") : undefined;
                return (
                  <th key={h.id} scope="col" aria-sort={dir} className="font-medium whitespace-nowrap">
                    <button
                      type="button"
                      className="w-full cursor-pointer px-3 py-2.5 text-left hover:text-fg"
                      onClick={() => cycle(h.column.id as SortKey)}
                    >
                      <FlexRender header={h} />
                      <span aria-hidden="true">{dir === "ascending" ? " ↑" : dir ? " ↓" : ""}</span>
                    </button>
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id} className="border-b border-line last:border-0 hover:bg-hover">
              {row.getAllCells().map((cell) =>
                cell.column.id === "title" ? (
                  <td key={cell.id} className="min-w-64 px-3 py-1">
                    <OpenTask task={row.original} onOpen={onOpen} />
                  </td>
                ) : (
                  <td key={cell.id} className="px-3 py-2 whitespace-nowrap text-muted">
                    <FlexRender cell={cell} />
                  </td>
                ),
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function OpenTask({ task, onOpen }: { task: Task; onOpen: (id: number) => void }) {
  return (
    <button
      type="button"
      id={`task-${task.id}`}
      className="cursor-pointer py-1 text-left font-medium wrap-anywhere hover:text-link hover:underline"
      onClick={() => onOpen(task.id)}
    >
      {task.title}
    </button>
  );
}

function Board({
  tasks,
  status,
  onOpen,
}: {
  tasks: Task[];
  status: Status | "all" | undefined;
  onOpen: (id: number) => void;
}) {
  const shown = !status
    ? STATUSES.filter((s) => s !== "done" && s !== "cancelled")
    : status === "all"
      ? STATUSES
      : [status];
  return (
    <div className="grid auto-cols-[minmax(15rem,1fr)] grid-flow-col gap-3 overflow-x-auto pb-2" role="region" aria-label="Board" tabIndex={0}>
      {shown.map((s) => {
        const cards = tasks.filter((t) => t.status === s);
        return (
          <section key={s} aria-labelledby={`col-${s}`} className="rounded-lg border border-line bg-surface p-3">
            <h2 id={`col-${s}`} className="mb-2 text-sm font-medium text-muted">
              {STATUS_LABEL[s]} ({cards.length})
            </h2>
            <ul className="grid gap-2">
              {cards.map((t) => (
                <li key={t.id} className="rounded-md border border-line bg-raised px-3 py-2 text-sm">
                  <OpenTask task={t} onOpen={onOpen} />
                  <p className="text-xs text-muted">
                    #{t.id} · {t.priority} · {t.project} · {t.claimed_by ?? "Unclaimed"}
                  </p>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}
