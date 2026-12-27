import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { ApprovalPending } from "./api";
import {
  addComment,
  commentsQuery,
  dependenciesQuery,
  setStatus,
  STATUS_LABEL,
  STATUSES,
  type Status,
  taskDetailQuery,
  taskKeys,
} from "./tasks";
import { timeAgo } from "./time";

export function TaskDrawer({ id, onClose, onOpen }: { id: number; onClose: () => void; onOpen: (id: number) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const client = useQueryClient();
  const detail = useQuery(taskDetailQuery(id));
  const comments = useQuery(commentsQuery(id));
  const deps = useQuery(dependenciesQuery(id));
  const [draft, setDraft] = useState("");
  const refresh = () => client.invalidateQueries({ queryKey: taskKeys.all });
  const status = useMutation({ mutationFn: (s: Status) => setStatus(id, s), onSuccess: refresh });
  const comment = useMutation({
    mutationFn: (body: string) => addComment(id, body),
    onSuccess: () => {
      setDraft("");
      return refresh();
    },
  });

  useEffect(() => {
    const el = dialog.current;
    el?.showModal();
    return () => el?.close();
  }, []);

  const task = detail.data?.task;
  return (
    <dialog
      ref={dialog}
      aria-labelledby="task-title"
      className="m-0 ml-auto h-dvh max-h-none w-full max-w-xl overflow-y-auto border-l border-line bg-surface p-5 text-fg backdrop:bg-black/50"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => e.target === e.currentTarget && onClose()}
    >
      <div className="mb-4 flex items-start justify-between gap-3">
        <h2 id="task-title" className="text-lg font-semibold wrap-anywhere">
          <span className="text-muted">#{id}</span> {task?.title}
        </h2>
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </div>
      {detail.isPending && <p role="status">Loading task…</p>}
      <Problem error={detail.error} />
      {task && (
        <>
          <dl className="mb-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm [&_dt]:text-muted">
            <dt>Priority</dt>
            <dd>{task.priority}</dd>
            <dt>Project</dt>
            <dd>{task.project}</dd>
            <dt>Lane</dt>
            <dd>{task.lane}</dd>
            <dt>Owner</dt>
            <dd>{task.claimed_by ?? "Unclaimed"}</dd>
            <dt>Updated</dt>
            <dd>{timeAgo(task.updated_at)}</dd>
            {task.evidence_ref && (
              <>
                <dt>Evidence</dt>
                <dd className="wrap-anywhere">{task.evidence_ref}</dd>
              </>
            )}
          </dl>
          <label className="mb-2 flex items-center gap-3 text-sm">
            Status
            <select
              className="field"
              value={task.status}
              disabled={status.isPending}
              onChange={(e) => {
                const next = STATUSES.find((s) => s === e.target.value);
                if (next) status.mutate(next);
              }}
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {STATUS_LABEL[s]}
                </option>
              ))}
            </select>
          </label>
          <Problem error={status.error} />
          <Section title="Notes">
            {task.notes ? (
              <pre className="font-sans text-sm whitespace-pre-wrap wrap-anywhere">{task.notes}</pre>
            ) : (
              <p className="text-sm text-muted">No notes.</p>
            )}
          </Section>
        </>
      )}
      {deps.error && <Problem error={deps.error} />}
      {deps.data && deps.data.dependencies.length > 0 && (
        <Section title="Waits on">
          <ul className="flex flex-wrap gap-2">
            {deps.data.dependencies.map((d) => (
              <li key={d.id}>
                <button type="button" className="btn" onClick={() => onOpen(d.depends_on_task_id)}>
                  #{d.depends_on_task_id}
                </button>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {!detail.isError && (
        <Section title="Comments">
          <Problem error={comments.error} />
          {comments.data?.comments.length === 0 && <p className="text-sm text-muted">No comments yet.</p>}
          <ul className="grid gap-3">
            {comments.data?.comments.map((c) => (
              <li key={c.id} className="text-sm">
                <p className="text-muted">
                  {c.author} · {timeAgo(c.created_at)}
                </p>
                <p className="whitespace-pre-wrap wrap-anywhere">{c.body}</p>
              </li>
            ))}
          </ul>
          <form
            className="mt-3 grid justify-items-start gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (draft.trim()) comment.mutate(draft.trim());
            }}
          >
            <label className="grid w-full gap-1 text-sm text-muted">
              Add a comment
              <textarea className="field w-full" rows={3} value={draft} onChange={(e) => setDraft(e.target.value)} />
            </label>
            <Problem error={comment.error} />
            <button type="submit" className="btn btn-primary" disabled={comment.isPending || !draft.trim()}>
              {comment.isPending ? "Adding…" : "Add comment"}
            </button>
          </form>
        </Section>
      )}
      <p className="mt-5 text-sm">
        <a href={`/ui/tasks/${id}`}>Edit everything in the classic view</a>
      </p>
    </dialog>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-5 border-t border-line pt-4">
      <h3 className="mb-2 text-sm font-medium">{title}</h3>
      {children}
    </section>
  );
}

function Problem({ error }: { error: Error | null }) {
  if (!error) return null;
  const pending = error instanceof ApprovalPending;
  return (
    <p role="alert" className={`my-2 text-sm ${pending ? "text-warn" : "text-danger"}`}>
      {error.message}{" "}
      {pending && (
        <Link to="/approvals/$id" params={{ id: String(error.approvalId) }}>
          Open the approval
        </Link>
      )}
    </p>
  );
}
