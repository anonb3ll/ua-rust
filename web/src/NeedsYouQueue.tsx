import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { fetchSession, profileCapabilityHint, sessionHasCapability } from "./api";
import {
  acceptTaskReview,
  answerQuestion,
  joinNames,
  needsYouKey,
  needsYouQuery,
  noQueueMessage,
  sendBackTaskReview,
  type NeedsYouRow,
  type Question,
} from "./needsYou";
import { NodeRunAnswer } from "./NodeRunAnswer";
import { Problem } from "./Problem";
import { formatTaskRunCount, parseNodeItemIdFromEvidenceRef, runKeys } from "./runs";
import { taskKeys } from "./tasks";
import { timeAgo } from "./time";

const SOURCE_LABEL: Record<string, string> = {
  approvals: "approvals",
  questions: "questions",
  tasks: "tasks",
  plans: "plans",
};
const KIND_LABEL: Record<NeedsYouRow["kind"], string> = {
  approval: "Approval",
  question: "Question",
  task: "Task",
  plan: "Plan",
};
const BLOCKS_LABEL: Record<string, string> = {
  all: "Blocks all of the agent's work",
  part: "Blocks part of the agent's work",
  nothing: "Blocks nothing",
};

type PendingAction =
  | { kind: "answer"; id: string }
  | { kind: "accept"; taskId: number }
  | { kind: "send_back"; taskId: number }
  | null;

/** Another agent's words: kept apart from the page's own text and its direction. */
function Words({ children }: { children: string }) {
  return <bdi className="break-words">{children}</bdi>;
}

export function NeedsYouQueue({ pollMs }: { pollMs: number | false }) {
  const client = useQueryClient();
  const queue = useQuery(needsYouQuery(pollMs));
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => fetchSession(signal),
    staleTime: 60_000,
  });
  const canAccept = sessionHasCapability(sessionQuery.data, "task_review_accept");
  const canSendBack = sessionHasCapability(sessionQuery.data, "task_review_send_back");
  const reviewProfileHint =
    !canAccept || !canSendBack
      ? profileCapabilityHint(
          sessionQuery.data,
          [!canAccept ? "Accept" : null, !canSendBack ? "Send back" : null]
            .filter(Boolean)
            .join(" and "),
          ["task_update"],
        )
      : null;
  const [sent, setSent] = useState<{ ok: boolean; text: string } | null>(null);

  // Kept here, not in the card: the card is gone once its question closes.
  const answer = useMutation({
    mutationFn: answerQuestion,
    onMutate: () => setSent(null),
    onSuccess: (r) =>
      setSent(
        r.delivered?.to_agent
          ? { ok: true, text: `Answer sent to ${r.delivered.to_agent}.` }
          : { ok: false, text: `Answer saved, but ${r.not_delivered ?? "nobody was told."}` },
      ),
    onSettled: () => client.invalidateQueries({ queryKey: needsYouKey }),
  });

  const invalidateReview = () => {
    void client.invalidateQueries({ queryKey: needsYouKey });
    void client.invalidateQueries({ queryKey: taskKeys.all });
    void client.invalidateQueries({ queryKey: runKeys.all });
  };

  const accept = useMutation({
    mutationFn: acceptTaskReview,
    onMutate: () => {
      setSent(null);
      answer.reset();
      sendBack.reset();
    },
    onSuccess: (r) => setSent({ ok: true, text: `Accepted task #${r.task_id} (marked done).` }),
    onSettled: invalidateReview,
  });

  const sendBack = useMutation({
    mutationFn: sendBackTaskReview,
    onMutate: () => {
      setSent(null);
      answer.reset();
      accept.reset();
    },
    onSuccess: (r) =>
      setSent({ ok: true, text: `Sent task #${r.task_id} back to ${r.next_owner}.` }),
    onSettled: invalidateReview,
  });

  const data = queue.data;
  const sources = Object.entries(data?.sources ?? {});
  const failed = sources.filter(([, s]) => s.error !== undefined).map(([name]) => SOURCE_LABEL[name] ?? name);
  const cut = sources.filter(([, s]) => (s.total ?? 0) > (s.shown ?? 0));
  const refusalMessage = queue.isError ? noQueueMessage(queue.error) : null;
  const headingSuffix = data
    ? data.total != null
      ? ` (${data.total})`
      : data.rows.length === 0
        ? " (incomplete)"
        : ` (${data.rows.length}+)`
    : "";
  const pendingAction: PendingAction =
    answer.isPending && answer.variables
      ? { kind: "answer", id: answer.variables.id }
      : accept.isPending && accept.variables
        ? { kind: "accept", taskId: accept.variables.task_id }
        : sendBack.isPending && sendBack.variables
          ? { kind: "send_back", taskId: sendBack.variables.task_id }
          : null;
  const busy = answer.isPending || accept.isPending || sendBack.isPending;

  return (
    <section aria-labelledby="needs-you-h" className="mb-8">
      <h2 id="needs-you-h" className="text-lg font-semibold">
        Waiting for you{headingSuffix}
      </h2>
      {sent && (
        <p role="status" className={`my-2 text-sm ${sent.ok ? "text-ok" : "text-warn"}`}>
          {sent.text}
        </p>
      )}
      <Problem error={answer.error ?? accept.error ?? sendBack.error} />
      {queue.isPending && (
        <p role="status" className="mt-2 text-sm text-muted">
          Loading what waits for you…
        </p>
      )}
      {refusalMessage && <p className="mt-2 text-sm text-muted">{refusalMessage}</p>}
      {queue.isError && !refusalMessage && (
        <p role="alert" className="my-2 text-sm text-danger">
          Could not load what waits for you: {queue.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void queue.refetch()}>
            Try again
          </button>
        </p>
      )}
      {failed.length > 0 && (
        <p role="alert" className="my-2 text-sm text-warn">
          Could not read your {joinNames(failed)}, so this list is not complete.{" "}
          <button type="button" className="btn ml-2" onClick={() => void queue.refetch()}>
            Try again
          </button>
        </p>
      )}
      {cut.map(([name, s]) => (
        <p key={name} className="my-2 text-sm text-muted">
          Showing the first {s.shown} of {s.total} {SOURCE_LABEL[name] ?? name}.
        </p>
      ))}
      {data && data.rows.length === 0 && data.complete && (
        <p className="mt-2 text-sm text-muted">Nothing waits for you.</p>
      )}
      {data && data.rows.length > 0 && (
        <ul className="mt-3 grid gap-3">
          {data.rows.map((row) => (
            <li key={`${row.kind}-${row.id}`}>
              <Row
                row={row}
                busy={busy}
                pendingAction={pendingAction}
                canAccept={canAccept}
                canSendBack={canSendBack}
                reviewProfileHint={reviewProfileHint}
                onAnswer={(option, text) => answer.mutate({ id: String(row.id), option, text })}
                onAccept={(taskId, runId, gen) =>
                  accept.mutate({ task_id: taskId, run_id: runId, review_generation: gen })
                }
                onSendBack={(taskId, runId, gen, note, onDone) =>
                  sendBack.mutate(
                    { task_id: taskId, run_id: runId, review_generation: gen, note },
                    { onSuccess: onDone },
                  )
                }
              />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Row({
  row,
  busy,
  pendingAction,
  canAccept,
  canSendBack,
  reviewProfileHint,
  onAnswer,
  onAccept,
  onSendBack,
}: {
  row: NeedsYouRow;
  busy: boolean;
  pendingAction: PendingAction;
  canAccept: boolean;
  canSendBack: boolean;
  reviewProfileHint: string | null;
  onAnswer: (option: string | undefined, text: string) => void;
  onAccept: (taskId: number, runId: string, reviewGeneration: number) => void;
  onSendBack: (
    taskId: number,
    runId: string,
    reviewGeneration: number,
    note: string,
    onDone: () => void,
  ) => void;
}) {
  // `#question-…` is what a question's link points to; the other cards must not
  // reuse the id of the approval's own card further down the page.
  const id = row.kind === "question" ? `question-${row.id}` : `needs-${row.kind}-${row.id}`;
  useEffect(() => {
    if (window.location.hash === `#${id}`) document.getElementById(id)?.scrollIntoView?.();
  }, [id]);
  const runCountLabel = formatTaskRunCount(row.task_run_index, row.task_run_count);
  const hasPendingReview =
    row.kind === "task" &&
    row.status === "waiting_review" &&
    typeof row.waiting_review_run_id === "string" &&
    row.waiting_review_run_id.length > 0 &&
    typeof row.review_generation === "number" &&
    row.review_generation >= 1;
  const pendingReviewAction =
    row.kind === "task" && pendingAction?.kind === "accept" && pendingAction.taskId === Number(row.id)
      ? "accept"
      : row.kind === "task" && pendingAction?.kind === "send_back" && pendingAction.taskId === Number(row.id)
        ? "send_back"
        : null;
  const sendingAnswer =
    row.kind === "question" && pendingAction?.kind === "answer" && pendingAction.id === String(row.id);
  const facts = [
    row.blocks ? (BLOCKS_LABEL[row.blocks] ?? row.blocks) : "Not said what it blocks",
    row.minutes ? `about ${row.minutes} min` : "no time estimate",
  ];
  return (
    <article id={id} aria-labelledby={`${id}-title`} className="rounded-lg border border-line bg-surface p-4">
      <h3 id={`${id}-title`} className="text-base font-semibold">
        <span className="chip">{KIND_LABEL[row.kind]}</span>
        {runCountLabel && (
          <>
            {" "}
            <span className="chip">{runCountLabel}</span>
          </>
        )}
        {row.kind === "plan" && typeof row.pending_items === "number" && (
          <>
            {" "}
            <span className="chip">
              {typeof row.total_items === "number" && row.total_items > 0
                ? `${row.pending_items} of ${row.total_items} pending`
                : `${row.pending_items} pending`}
            </span>
          </>
        )}{" "}
        <Words>{row.title}</Words>
      </h3>
      <p className="mt-1 text-sm text-muted">
        {row.from && (
          <>
            From <Words>{row.from}</Words>,{" "}
          </>
        )}
        <time dateTime={row.created_at} title={row.created_at}>
          {timeAgo(row.created_at)}
        </time>
        {" · "}
        {facts.join(" · ")}
      </p>
      <p className="mt-2 text-sm whitespace-pre-line">
        {row.why ? <Words>{row.why}</Words> : <span className="text-muted">No reason given.</span>}
      </p>
      {hasPendingReview && row.evidence_ref && (
        <details className="mt-2 text-xs text-muted">
          <summary className="cursor-pointer">Technical details</summary>
          <p className="mt-1">
            Evidence: <code className="wrap-anywhere">{row.evidence_ref}</code>
          </p>
        </details>
      )}
      {hasPendingReview && (
        <NodeRunAnswer
          itemId={parseNodeItemIdFromEvidenceRef(row.evidence_ref)}
          runStatus="finished"
          variant="review"
        />
      )}
      {row.kind === "approval" && (
        <p className="mt-3">
          <Link to="/approvals/$id" params={{ id: String(row.id) }} className="btn no-underline">
            Open approval #{row.id}
          </Link>
        </p>
      )}
      {row.kind === "plan" && (
        <p className="mt-3">
          <Link to="/plans/$id" params={{ id: String(row.id) }} className="btn no-underline">
            Open plan
          </Link>
        </p>
      )}
      {row.kind === "task" && !hasPendingReview && (
        <p className="mt-3">
          <Link to="/work" search={{ task: Number(row.id) }} className="btn no-underline">
            Open task #{row.id}
          </Link>
        </p>
      )}
      {hasPendingReview && row.waiting_review_run_id && typeof row.review_generation === "number" && (
        <TaskReviewActions
          taskId={Number(row.id)}
          runId={row.waiting_review_run_id}
          reviewGeneration={row.review_generation}
          busy={busy}
          pendingReviewAction={pendingReviewAction}
          canAccept={canAccept}
          canSendBack={canSendBack}
          reviewProfileHint={reviewProfileHint}
          onAccept={onAccept}
          onSendBack={onSendBack}
        />
      )}
      {row.question && <AnswerForm q={row.question} busy={busy} sending={sendingAnswer} onAnswer={onAnswer} />}
    </article>
  );
}

function TaskReviewActions({
  taskId,
  runId,
  reviewGeneration,
  busy,
  pendingReviewAction,
  canAccept,
  canSendBack,
  reviewProfileHint,
  onAccept,
  onSendBack,
}: {
  taskId: number;
  runId: string;
  reviewGeneration: number;
  busy: boolean;
  pendingReviewAction: "accept" | "send_back" | null;
  canAccept: boolean;
  canSendBack: boolean;
  reviewProfileHint: string | null;
  onAccept: (taskId: number, runId: string, reviewGeneration: number) => void;
  onSendBack: (
    taskId: number,
    runId: string,
    reviewGeneration: number,
    note: string,
    onDone: () => void,
  ) => void;
}) {
  const [sendingBack, setSendingBack] = useState(false);
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | null>(null);
  const noteRef = useRef<HTMLTextAreaElement>(null);
  const showSendBackForm = sendingBack && canSendBack;
  useEffect(() => {
    if (showSendBackForm) noteRef.current?.focus();
  }, [showSendBackForm]);
  return (
    <div className="mt-3 grid gap-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy || !canAccept}
          title={!canAccept ? (reviewProfileHint ?? undefined) : undefined}
          onClick={() => onAccept(taskId, runId, reviewGeneration)}
        >
          {pendingReviewAction === "accept" ? "Accepting…" : "Accept"}
        </button>
        <button
          type="button"
          className="btn"
          aria-expanded={showSendBackForm}
          disabled={busy || !canSendBack}
          title={!canSendBack ? (reviewProfileHint ?? undefined) : undefined}
          onClick={() => {
            setSendingBack((v) => !v);
            setNoteError(null);
          }}
        >
          Send back
        </button>
        <Link to="/work" search={{ task: taskId }} className="btn no-underline">
          Open task #{taskId}
        </Link>
      </div>
      {(canAccept || canSendBack) && (
        <p className="text-xs text-muted">
          Accept marks this task done. Send back returns it to the agent with your note.
        </p>
      )}
      {reviewProfileHint && (
        <p data-slot="review-profile-note" className="text-xs text-warn">
          {reviewProfileHint}
        </p>
      )}
      {showSendBackForm && (
        <form
          className="grid gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            const trimmed = note.trim();
            if (!trimmed) {
              setNoteError("Add a note explaining what needs to change.");
              return;
            }
            setNoteError(null);
            onSendBack(taskId, runId, reviewGeneration, trimmed, () => {
              setSendingBack(false);
              setNote("");
            });
          }}
        >
          <label className="grid gap-1">
            <span className="text-xs text-muted">Note for the agent (required)</span>
            <textarea
              ref={noteRef}
              rows={2}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              disabled={busy}
              className="rounded border border-line bg-bg px-2.5 py-1.5 text-sm"
              placeholder="Explain what should be fixed before marking done"
            />
          </label>
          {noteError && (
            <p role="alert" className="text-xs text-danger">
              {noteError}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {pendingReviewAction === "send_back" ? "Sending back…" : "Confirm send back"}
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => {
                setSendingBack(false);
                setNote("");
                setNoteError(null);
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      )}
    </div>
  );
}

function AnswerForm({
  q,
  busy,
  sending,
  onAnswer,
}: {
  q: Question;
  busy: boolean;
  sending: boolean;
  onAnswer: (option: string | undefined, text: string) => void;
}) {
  const [option, setOption] = useState<string>();
  const [text, setText] = useState("");
  const fallback = q.options.find((o) => o.key === q.default_option);
  const words = q.options.length > 0 ? "Add a remark, or answer in your own words" : "Your answer";
  return (
    <form
      className="mt-3 grid gap-3 text-sm"
      onSubmit={(e) => {
        e.preventDefault();
        onAnswer(option, text);
      }}
    >
      {q.options.length > 0 && (
        <fieldset className="grid gap-2 border-0 p-0">
          <legend className="sr-only">Choices</legend>
          {q.options.map((o) => (
            <label key={o.key} className="flex items-start gap-2">
              <input
                type="radio"
                name={`answer-${q.question_id}`}
                value={o.key}
                checked={option === o.key}
                onChange={() => setOption(o.key)}
              />
              <span>
                <Words>{o.label}</Words>
                {o.key === q.recommended && <span className="chip ml-2">The agent recommends this</span>}
                {o.effect && (
                  <span className="block text-muted">
                    <Words>{o.effect}</Words>
                  </span>
                )}
              </span>
            </label>
          ))}
          {option !== undefined && (
            <div>
              <button
                type="button"
                className="btn text-xs"
                disabled={busy}
                onClick={() => setOption(undefined)}
              >
                Clear choice
              </button>
            </div>
          )}
        </fieldset>
      )}
      <label className="grid gap-1">
        <span className="text-muted">{words}</span>
        <textarea
          className="field w-full"
          rows={2}
          maxLength={2000}
          dir="auto"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
      </label>
      {fallback && q.default_after && (
        <p className="m-0 text-muted">
          Without an answer the agent may choose “<Words>{fallback.label}</Words>” from{" "}
          <time dateTime={q.default_after}>{new Date(q.default_after).toLocaleString()}</time>.
        </p>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <button type="submit" className="btn btn-primary" disabled={busy || (!option && text.trim() === "")}>
          {sending ? "Sending…" : "Send answer"}
        </button>
        <span className="text-muted">
          {q.needs_go
            ? "This only answers the question. The next step still needs your separate approval."
            : "This only answers the question. It approves nothing."}
        </span>
      </div>
    </form>
  );
}
