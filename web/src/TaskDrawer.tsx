import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { fetchSession, profileCapabilityHint, sessionHasCapability } from "./api";
import { CopyPrompt } from "./CopyPrompt";
import { acceptTaskReview, needsYouKey, sendBackTaskReview } from "./needsYou";
import { NodeRunAnswer } from "./NodeRunAnswer";
import { Problem } from "./Problem";
import { formatTaskRunCount, parseNodeItemIdFromEvidenceRef, runKeys } from "./runs";
import {
  addComment,
  addDependency,
  appendNote,
  blocksQuery,
  buildTaskUpdatePatch,
  commentsQuery,
  dependenciesQuery,
  draftFromTask,
  draftsEqual,
  isUntrusted,
  mergeServerDraft,
  parsePositiveTaskId,
  PRIORITIES,
  type Priority,
  removeDependency,
  reviewerHandoffPrompt,
  STATUS_LABEL,
  STATUSES,
  taskDetailQuery,
  type TaskEditDraft,
  taskKeys,
  type TaskObjectResponse,
  type TaskRecord,
  type TaskUpdatePatch,
  unclearableBlankedFields,
  updateTask,
  writerHandoffPrompt,
} from "./tasks";

interface TaskDrawerProps {
  id: number;
  justCreated?: boolean;
  onClose: () => void;
  onOpen: (id: number) => void;
}

export function TaskDrawer({ id, justCreated = false, onClose, onOpen }: TaskDrawerProps) {
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const el = dialog.current;
    el?.showModal();
    return () => el?.close();
  }, []);

  return (
    <dialog
      ref={dialog}
      aria-labelledby="task-title"
      className="m-0 ml-auto h-dvh max-h-none w-full max-w-2xl overflow-y-auto border-l border-line bg-surface p-5 text-fg backdrop:bg-black/50"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => e.target === e.currentTarget && onClose()}
    >
      {/* Keying the body by task id resets all local drafts, notices and mutation state cleanly. */}
      <TaskDrawerBody key={id} id={id} justCreated={justCreated} onClose={onClose} onOpen={onOpen} />
    </dialog>
  );
}

function isCompleteTaskRecord(value: Partial<TaskRecord> | undefined): value is TaskRecord {
  return Boolean(
    value &&
      typeof value.id === "number" &&
      typeof value.title === "string" &&
      typeof value.status === "string" &&
      typeof value.priority === "string" &&
      typeof value.project === "string" &&
      typeof value.lane === "string",
  );
}

function TaskDrawerBody({ id, justCreated, onClose, onOpen }: Required<TaskDrawerProps>) {
  const client = useQueryClient();
  const detail = useQuery(taskDetailQuery(id));
  const comments = useQuery(commentsQuery(id));
  const deps = useQuery(dependenciesQuery(id));
  const blocks = useQuery(blocksQuery(id));
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    staleTime: 60_000,
  });
  const canUpdateTask = sessionHasCapability(sessionQuery.data, "task_update");
  const canAcceptReview = sessionHasCapability(sessionQuery.data, "task_review_accept");
  const canSendBackReview = sessionHasCapability(sessionQuery.data, "task_review_send_back");
  const updateProfileHint = !canUpdateTask
    ? profileCapabilityHint(sessionQuery.data, "updating tasks", ["task_update"])
    : null;
  const reviewProfileHint =
    !canAcceptReview || !canSendBackReview
      ? profileCapabilityHint(
          sessionQuery.data,
          [!canAcceptReview ? "Accept" : null, !canSendBackReview ? "Send back" : null]
            .filter(Boolean)
            .join(" and "),
          ["task_update"],
        )
      : null;
  const task = detail.data?.task;

  const [editDraft, setEditDraft] = useState<TaskEditDraft | null>(null);
  const [editError, setEditError] = useState<string | null>(null);
  const [editNotice, setEditNotice] = useState<string | null>(null);
  const baseDraftRef = useRef<TaskEditDraft | null>(null);

  const [noteDraft, setNoteDraft] = useState("");
  const [depInput, setDepInput] = useState("");
  const [depError, setDepError] = useState<string | null>(null);
  const [commentDraft, setCommentDraft] = useState("");
  const [sendBackOpen, setSendBackOpen] = useState(false);
  const [sendBackNote, setSendBackNote] = useState("");
  const [sendBackError, setSendBackError] = useState<string | null>(null);
  const [reviewNotice, setReviewNotice] = useState<string | null>(null);
  const [handoffOpen, setHandoffOpen] = useState(justCreated);
  useEffect(() => {
    if (justCreated) setHandoffOpen(true);
  }, [justCreated]);

  useEffect(() => {
    if (!task) return;
    const nextBase = draftFromTask(task);
    const prevBase = baseDraftRef.current;
    if (!prevBase) {
      baseDraftRef.current = nextBase;
      setEditDraft(nextBase);
      return;
    }
    if (!draftsEqual(prevBase, nextBase)) {
      baseDraftRef.current = nextBase;
      setEditDraft((prev) => (prev ? mergeServerDraft(prev, prevBase, nextBase) : nextBase));
    }
  }, [task]);

  const refresh = () => client.invalidateQueries({ queryKey: taskKeys.all });

  const editMutation = useMutation({
    mutationFn: (patch: TaskUpdatePatch) => updateTask(patch),
    onSuccess: (saved) => {
      setEditError(null);
      setEditNotice("Changes saved.");
      if (isCompleteTaskRecord(saved)) {
        const settled = draftFromTask(saved);
        baseDraftRef.current = settled;
        setEditDraft(settled);
        client.setQueryData<TaskObjectResponse | undefined>([...taskKeys.detail(id), "object"], (old) =>
          old ? { ...old, task: saved } : undefined,
        );
      }
      return refresh();
    },
  });

  const noteMutation = useMutation({
    mutationFn: (note: string) => appendNote(id, note),
    onSuccess: () => {
      setNoteDraft("");
      return refresh();
    },
  });

  const addDepMutation = useMutation({
    mutationFn: (other: number) => addDependency(id, other),
    onSuccess: () => {
      setDepInput("");
      setDepError(null);
      return refresh();
    },
  });

  const removeDepMutation = useMutation({
    mutationFn: (depId: number) => removeDependency(depId),
    onSuccess: () => refresh(),
  });

  const commentMutation = useMutation({
    mutationFn: (body: string) => addComment(id, body),
    onSuccess: () => {
      setCommentDraft("");
      return refresh();
    },
  });

  const refreshAfterReview = () => {
    void client.invalidateQueries({ queryKey: taskKeys.all });
    void client.invalidateQueries({ queryKey: needsYouKey });
    void client.invalidateQueries({ queryKey: runKeys.all });
  };

  const acceptMutation = useMutation({
    mutationFn: acceptTaskReview,
    onMutate: () => {
      setReviewNotice(null);
      sendBackMutation.reset();
    },
    onSuccess: () => {
      setSendBackOpen(false);
      setReviewNotice("Accepted. Task marked done.");
      refreshAfterReview();
    },
  });

  const sendBackMutation = useMutation({
    mutationFn: sendBackTaskReview,
    onMutate: () => {
      setReviewNotice(null);
      acceptMutation.reset();
    },
    onSuccess: (res) => {
      setSendBackOpen(false);
      setSendBackNote("");
      setSendBackError(null);
      setReviewNotice(`Sent back to ${res.next_owner}.`);
      refreshAfterReview();
    },
  });

  const untrusted = task ? isUntrusted(task) : false;
  const showHandoff = Boolean(
    task && task.status === "open" && !untrusted && !task.claimed_by && comments.isSuccess,
  );

  function handleEditSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!task || !editDraft) return;
    setEditError(null);
    setEditNotice(null);
    if (!editDraft.title.trim()) {
      setEditError("Title must not be empty.");
      return;
    }
    const patch = buildTaskUpdatePatch(task, editDraft);
    if (!patch) {
      const blanked = unclearableBlankedFields(task, editDraft);
      setEditNotice(
        blanked.length > 0 ? `${blanked.join(", ")} cannot be cleared here.` : "No changes to save.",
      );
      return;
    }
    editMutation.mutate(patch);
  }

  function handleAddDependency(e: React.FormEvent) {
    e.preventDefault();
    setDepError(null);
    const other = parsePositiveTaskId(depInput, true);
    if (other === null) {
      setDepError("Enter a positive task number.");
      return;
    }
    addDepMutation.mutate(other);
  }

  return (
    <>
      <div className="mb-3 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="task-title" className="text-lg font-semibold wrap-anywhere">
            <span className="text-muted">#{id}</span> {task?.title}
          </h2>
          {task && (
            <div className="mt-1.5 flex flex-wrap gap-1.5 text-xs">
              <span className="rounded border border-line bg-raised px-2 py-0.5">{STATUS_LABEL[task.status]}</span>
              <span className="rounded border border-line bg-raised px-2 py-0.5">{task.priority}</span>
              <span className="rounded border border-line bg-raised px-2 py-0.5">{task.project}</span>
              {untrusted && (
                <span className="rounded border border-danger px-2 py-0.5 font-medium text-danger">
                  untrusted
                </span>
              )}
            </div>
          )}
        </div>
        <button type="button" className="btn shrink-0" onClick={onClose}>
          Close
        </button>
      </div>

      {detail.isPending && <p role="status">Loading task…</p>}
      <Problem error={detail.error} />

      {reviewNotice && (
        <p role="status" className="mb-3 text-sm text-ok">
          {reviewNotice}
        </p>
      )}
      {task &&
        task.status === "waiting_review" &&
        task.waiting_review_run_id &&
        typeof task.review_generation === "number" &&
        task.review_generation >= 1 && (
          <section
            aria-label="Pending run review"
            className="mb-4 rounded-lg border border-line bg-raised p-4 text-sm"
          >
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-semibold">Awaiting your review</h3>
              {formatTaskRunCount(
                task.pending_review_run?.task_run_index,
                task.pending_review_run?.task_run_count,
              ) && (
                <span className="chip">
                  {formatTaskRunCount(
                    task.pending_review_run?.task_run_index,
                    task.pending_review_run?.task_run_count,
                  )}
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-muted">
              Run{" "}
              <Link
                to="/runs/$id"
                params={{ id: task.waiting_review_run_id }}
                className="font-mono"
              >
                {task.waiting_review_run_id}
              </Link>
              {task.pending_review_run?.agent ? ` by ${task.pending_review_run.agent}` : ""}
              {task.pending_review_run?.reviewer_label
                ? ` · reviewer: ${task.pending_review_run.reviewer_label}`
                : ""}
            </p>
            {task.pending_review_run?.evidence_ref && (
              <p className="mt-2 text-xs">
                <span className="text-muted">Evidence: </span>
                <code className="wrap-anywhere">
                  {task.pending_review_run.evidence_ref}
                </code>
              </p>
            )}
            <NodeRunAnswer
              itemId={parseNodeItemIdFromEvidenceRef(task.pending_review_run?.evidence_ref)}
              runStatus={task.pending_review_run?.state ?? "finished"}
              variant="review"
            />
            <Problem error={acceptMutation.error ?? sendBackMutation.error} />
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                className="btn btn-primary"
                disabled={acceptMutation.isPending || sendBackMutation.isPending || !canAcceptReview}
                title={!canAcceptReview ? (reviewProfileHint ?? undefined) : undefined}
                onClick={() =>
                  acceptMutation.mutate({
                    task_id: task.id,
                    run_id: task.waiting_review_run_id!,
                    review_generation: task.review_generation!,
                  })
                }
              >
                Accept
              </button>
              <button
                type="button"
                className="btn"
                disabled={acceptMutation.isPending || sendBackMutation.isPending || !canSendBackReview}
                title={!canSendBackReview ? (reviewProfileHint ?? undefined) : undefined}
                onClick={() => {
                  setSendBackOpen((v) => !v);
                  setSendBackError(null);
                }}
              >
                Send back
              </button>
            </div>
            {reviewProfileHint && (
              <p data-slot="review-profile-note" className="mt-2 text-xs text-warn">
                {reviewProfileHint}
              </p>
            )}
            {sendBackOpen && canSendBackReview && (
              <form
                className="mt-3 grid gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  const trimmed = sendBackNote.trim();
                  if (!trimmed) {
                    setSendBackError("Add a note explaining what needs to change.");
                    return;
                  }
                  setSendBackError(null);
                  sendBackMutation.mutate({
                    task_id: task.id,
                    run_id: task.waiting_review_run_id!,
                    review_generation: task.review_generation!,
                    note: trimmed,
                  });
                }}
              >
                <label className="grid gap-1">
                  <span className="text-xs text-muted">Note for the agent (required)</span>
                  <textarea
                    rows={3}
                    value={sendBackNote}
                    onChange={(e) => setSendBackNote(e.target.value)}
                    disabled={acceptMutation.isPending || sendBackMutation.isPending}
                    className="rounded border border-line bg-bg px-2.5 py-1.5 text-sm"
                    placeholder="Explain what should be fixed before marking done"
                  />
                </label>
                {sendBackError && (
                  <p role="alert" className="text-xs text-danger">
                    {sendBackError}
                  </p>
                )}
                <div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={acceptMutation.isPending || sendBackMutation.isPending}
                  >
                    Confirm send back
                  </button>
                </div>
              </form>
            )}
          </section>
        )}

      {showHandoff && task && (
        <details
          className="mb-4 rounded-lg border border-line bg-raised p-4 text-sm"
          open={handoffOpen}
          onToggle={(e) => setHandoffOpen(e.currentTarget.open)}
        >
          <summary className="cursor-pointer font-medium">Draft and review with two AI assistants</summary>
          <div className="mt-3 grid gap-4">
            <p className="text-muted">
              Choose two <Link to="/agents">assistants</Link> that use this workspace, each with its own name. Paste the
              first message into one app and the second into the other. Each app looks up the task by number using its
              own permissions.
            </p>
            <div className="grid gap-3">
              <div>
                <h3 className="mb-1 text-sm font-medium">1. Ask the first assistant to draft</h3>
                <CopyPrompt
                  label="Message for the writer"
                  value={writerHandoffPrompt(task.id)}
                  rows={5}
                  buttonLabel="Copy writer message"
                />
              </div>
              <div>
                <h3 className="mb-1 text-sm font-medium">2. Wait for the draft, then ask a different assistant</h3>
                <CopyPrompt
                  label="Message for the reviewer"
                  value={reviewerHandoffPrompt(task.id)}
                  rows={5}
                  buttonLabel="Copy reviewer message"
                />
              </div>
              <div>
                <h3 className="mb-1 text-sm font-medium">3. Check the result</h3>
                <p className="mb-2 text-muted">
                  Check who wrote each comment and decide what to use. If an assistant needs permission, check{" "}
                  <Link to="/approvals">Approvals</Link> or ask your administrator.
                </p>
                <button
                  type="button"
                  className="btn"
                  onClick={() => {
                    void comments.refetch();
                    document.getElementById("task-comments-heading")?.scrollIntoView({ behavior: "smooth" });
                  }}
                >
                  Refresh and read the comments
                </button>
              </div>
            </div>
          </div>
        </details>
      )}

      {task && (
        <>
          <section aria-labelledby="task-details-heading" className="mb-4">
            <h3 id="task-details-heading" className="mb-2 text-sm font-medium">
              Details
            </h3>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm [&_dt]:text-muted">
              <dt>Lane</dt>
              <dd>{task.lane}</dd>
              <dt>Domain</dt>
              <dd>{task.domain}</dd>
              <dt>Claimed by</dt>
              <dd>
                {task.claimed_by ? (
                  <>
                    {task.claimed_by}
                    {task.lock_expires_at && <span className="text-muted"> until {task.lock_expires_at}</span>}
                  </>
                ) : (
                  <span className="text-muted">Unclaimed</span>
                )}
              </dd>
              {task.parent_id !== null && (
                <>
                  <dt>Parent</dt>
                  <dd>
                    <button
                      type="button"
                      className="cursor-pointer border-0 bg-transparent p-0 text-link underline"
                      onClick={() => onOpen(task.parent_id!)}
                    >
                      #{task.parent_id}
                    </button>
                  </dd>
                </>
              )}
              {task.next_owner && (
                <>
                  <dt>Next owner</dt>
                  <dd>{task.next_owner}</dd>
                </>
              )}
              {task.waiting_on && (
                <>
                  <dt>Waiting on</dt>
                  <dd className="wrap-anywhere">{task.waiting_on}</dd>
                </>
              )}
              {task.due_at && (
                <>
                  <dt>Due</dt>
                  <dd>{task.due_at}</dd>
                </>
              )}
              {task.evidence_ref && (
                <>
                  <dt>Evidence</dt>
                  <dd className="font-mono text-xs wrap-anywhere">{task.evidence_ref}</dd>
                </>
              )}
              {task.branch && (
                <>
                  <dt>Branch</dt>
                  <dd className="font-mono text-xs wrap-anywhere">{task.branch}</dd>
                </>
              )}
              {task.worktree_path && (
                <>
                  <dt>Worktree</dt>
                  <dd className="font-mono text-xs wrap-anywhere">{task.worktree_path}</dd>
                </>
              )}
              <dt>Created</dt>
              <dd>
                <time dateTime={task.created_at}>{task.created_at}</time>
              </dd>
              <dt>Updated</dt>
              <dd>
                <time dateTime={task.updated_at}>{task.updated_at}</time>
              </dd>
              {task.completed_at && (
                <>
                  <dt>Completed</dt>
                  <dd>
                    <time dateTime={task.completed_at}>{task.completed_at}</time>
                  </dd>
                </>
              )}
            </dl>
          </section>

          {editDraft && (
            <Section title="Update">
              <form className="grid gap-3" onSubmit={handleEditSubmit}>
                <label className="grid gap-1 text-sm text-muted">
                  Title
                  <input
                    type="text"
                    className="field w-full"
                    required
                    maxLength={300}
                    value={editDraft.title}
                    onChange={(e) => setEditDraft({ ...editDraft, title: e.target.value })}
                  />
                </label>
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="grid gap-1 text-sm text-muted">
                    Status
                    <select
                      className="field w-full"
                      value={editDraft.status}
                      onChange={(e) => {
                        const next = STATUSES.find((s) => s === e.target.value);
                        if (next) setEditDraft({ ...editDraft, status: next });
                      }}
                    >
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {STATUS_LABEL[s]}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="grid gap-1 text-sm text-muted">
                    Priority
                    <select
                      className="field w-full"
                      value={editDraft.priority}
                      onChange={(e) => {
                        const next = PRIORITIES.find((p) => p === e.target.value);
                        if (next) setEditDraft({ ...editDraft, priority: next as Priority });
                      }}
                    >
                      {PRIORITIES.map((p) => (
                        <option key={p} value={p}>
                          {p}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="grid gap-1 text-sm text-muted">
                    Project
                    <input
                      type="text"
                      className="field w-full"
                      value={editDraft.project}
                      onChange={(e) => setEditDraft({ ...editDraft, project: e.target.value })}
                    />
                  </label>
                  <label className="grid gap-1 text-sm text-muted">
                    Lane
                    <input
                      type="text"
                      className="field w-full"
                      value={editDraft.lane}
                      onChange={(e) => setEditDraft({ ...editDraft, lane: e.target.value })}
                    />
                  </label>
                  <label className="grid gap-1 text-sm text-muted">
                    Due
                    <input
                      type="text"
                      className="field w-full"
                      placeholder="2026-12-01"
                      value={editDraft.due_at}
                      onChange={(e) => setEditDraft({ ...editDraft, due_at: e.target.value })}
                    />
                  </label>
                  <label className="grid gap-1 text-sm text-muted">
                    Evidence
                    <input
                      type="text"
                      className="field w-full"
                      value={editDraft.evidence_ref}
                      onChange={(e) => setEditDraft({ ...editDraft, evidence_ref: e.target.value })}
                    />
                  </label>
                </div>
                {editError && (
                  <p role="alert" className="text-sm text-danger">
                    {editError}
                  </p>
                )}
                <Problem error={editMutation.error} />
                {updateProfileHint && (
                  <p data-slot="task-update-profile-note" className="text-xs text-warn">
                    {updateProfileHint}
                  </p>
                )}
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={editMutation.isPending || !canUpdateTask}
                    title={updateProfileHint ?? undefined}
                  >
                    {editMutation.isPending ? "Saving…" : "Save changes"}
                  </button>
                  {editNotice && (
                    <span role="status" className="text-sm text-muted">
                      {editNotice}
                    </span>
                  )}
                </div>
              </form>
            </Section>
          )}

          <Section title="Notes">
            {task.notes ? (
              <pre className="mb-3 font-sans text-sm whitespace-pre-wrap wrap-anywhere">{task.notes}</pre>
            ) : (
              <p className="mb-3 text-sm text-muted">No notes.</p>
            )}
            <form
              className="grid justify-items-start gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (noteDraft.trim()) noteMutation.mutate(noteDraft.trim());
              }}
            >
              <label className="grid w-full gap-1 text-sm text-muted">
                Append a note
                <textarea
                  className="field w-full"
                  rows={3}
                  required
                  maxLength={2000}
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                />
              </label>
              <Problem error={noteMutation.error} />
              {updateProfileHint && (
                <p data-slot="task-note-profile-note" className="text-xs text-warn">
                  {updateProfileHint}
                </p>
              )}
              <button
                type="submit"
                className="btn"
                disabled={noteMutation.isPending || !noteDraft.trim() || !canUpdateTask}
                title={updateProfileHint ?? undefined}
              >
                {noteMutation.isPending ? "Appending…" : "Append note"}
              </button>
            </form>
          </Section>
        </>
      )}

      {!detail.isError && (
        <Section title="Dependencies">
          <div className="grid gap-3">
            <div>
              <h4 className="mb-1.5 text-xs font-medium tracking-wide text-muted uppercase">Waits on</h4>
              <Problem error={deps.error} />
              <Problem error={removeDepMutation.error} />
              {deps.data?.truncated && (
                <p className="mb-1 text-xs text-muted">Showing the first page of dependencies.</p>
              )}
              {deps.data && deps.data.dependencies.length === 0 && <p className="text-sm text-muted">Nothing.</p>}
              {deps.data && deps.data.dependencies.length > 0 && (
                <ul className="grid gap-2">
                  {deps.data.dependencies.map((d) => (
                    <li key={d.id} className="flex flex-wrap items-center gap-2 text-sm">
                      <button type="button" className="btn" onClick={() => onOpen(d.depends_on_task_id)}>
                        #{d.depends_on_task_id}
                      </button>
                      {d.created_by && <span className="text-xs text-muted">added by {d.created_by}</span>}
                      <button
                        type="button"
                        className="btn border-danger text-danger"
                        aria-label={`Remove dependency on #${d.depends_on_task_id}`}
                        disabled={removeDepMutation.isPending}
                        onClick={() => removeDepMutation.mutate(d.id)}
                      >
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h4 className="mb-1.5 text-xs font-medium tracking-wide text-muted uppercase">Blocks</h4>
              <Problem error={blocks.error} />
              {blocks.data?.truncated && (
                <p className="mb-1 text-xs text-muted">Showing the first 200 blocked tasks.</p>
              )}
              {blocks.data && blocks.data.blocks.length === 0 && <p className="text-sm text-muted">Nothing.</p>}
              {blocks.data && blocks.data.blocks.length > 0 && (
                <ul className="flex flex-wrap gap-2">
                  {blocks.data.blocks.map((b) => (
                    <li key={b.edge_id} className="flex items-center gap-1.5 text-sm">
                      <button type="button" className="btn" onClick={() => onOpen(b.task_id)}>
                        #{b.task_id}
                      </button>
                      {b.title && <span className="text-xs text-muted">{b.title}</span>}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <form className="flex flex-wrap items-end gap-2" onSubmit={handleAddDependency}>
              <label className="grid gap-1 text-sm text-muted">
                Wait on task id
                <input
                  type="text"
                  inputMode="numeric"
                  className="field w-32"
                  placeholder="#123"
                  value={depInput}
                  onChange={(e) => setDepInput(e.target.value)}
                />
              </label>
              <button type="submit" className="btn" disabled={addDepMutation.isPending || !depInput.trim()}>
                {addDepMutation.isPending ? "Adding…" : "Add dependency"}
              </button>
            </form>
            {depError && (
              <p role="alert" className="text-sm text-danger">
                {depError}
              </p>
            )}
            <Problem error={addDepMutation.error} />
          </div>
        </Section>
      )}

      {!detail.isError && (
        <Section title="Comments" headingId="task-comments-heading">
          <Problem error={comments.error} />
          {comments.data?.comments.length === 0 && <p className="text-sm text-muted">No comments yet.</p>}
          {comments.data && comments.data.comments.length > 0 && (
            <ol className="grid gap-3">
              {comments.data.comments.map((c) => (
                <li key={c.id} className="text-sm">
                  <p className="text-muted">
                    <strong className="text-fg">{c.author}</strong> ·{" "}
                    <time dateTime={c.created_at}>{c.created_at}</time>
                    {c.parent_comment_id != null && <> · reply to #{c.parent_comment_id}</>}
                  </p>
                  <pre className="mt-1 font-sans text-sm whitespace-pre-wrap wrap-anywhere">{c.body}</pre>
                </li>
              ))}
            </ol>
          )}
          <form
            className="mt-3 grid justify-items-start gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (commentDraft.trim()) commentMutation.mutate(commentDraft.trim());
            }}
          >
            <label className="grid w-full gap-1 text-sm text-muted">
              Add a comment
              <textarea
                className="field w-full"
                rows={3}
                required
                maxLength={8000}
                value={commentDraft}
                onChange={(e) => setCommentDraft(e.target.value)}
              />
            </label>
            <Problem error={commentMutation.error} />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={commentMutation.isPending || !commentDraft.trim()}
            >
              {commentMutation.isPending ? "Adding…" : "Add comment"}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}

function Section({ title, headingId, children }: { title: string; headingId?: string; children: ReactNode }) {
  return (
    <section className="mt-5 border-t border-line pt-4">
      <h3 id={headingId} className="mb-2 text-sm font-medium">
        {title}
      </h3>
      {children}
    </section>
  );
}
