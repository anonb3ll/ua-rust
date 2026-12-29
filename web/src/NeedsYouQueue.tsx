import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { answerQuestion, hasNoQueue, needsYouKey, needsYouQuery, type NeedsYouRow, type Question } from "./needsYou";
import { Problem } from "./Problem";
import { timeAgo } from "./time";

const SOURCE_LABEL: Record<string, string> = { approvals: "approvals", questions: "questions", tasks: "tasks" };
const KIND_LABEL: Record<NeedsYouRow["kind"], string> = { approval: "Approval", question: "Question", task: "Task" };
const BLOCKS_LABEL: Record<string, string> = {
  all: "Blocks all of the agent's work",
  part: "Blocks part of the agent's work",
  nothing: "Blocks nothing",
};

/** Another agent's words: kept apart from the page's own text and its direction. */
function Words({ children }: { children: string }) {
  return <bdi className="break-words">{children}</bdi>;
}

export function NeedsYouQueue({ pollMs }: { pollMs: number | false }) {
  const client = useQueryClient();
  const queue = useQuery(needsYouQuery(pollMs));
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

  const data = queue.data;
  const sources = Object.entries(data?.sources ?? {});
  const failed = sources.filter(([, s]) => s.error !== undefined).map(([name]) => SOURCE_LABEL[name] ?? name);
  const cut = sources.filter(([, s]) => (s.total ?? 0) > (s.shown ?? 0));

  return (
    <section aria-labelledby="needs-you-h" className="mb-8">
      <h2 id="needs-you-h" className="text-lg font-semibold">
        Waiting for you{data ? ` (${data.total ?? `${data.rows.length}+`})` : ""}
      </h2>
      {sent && (
        <p role="status" className={`my-2 text-sm ${sent.ok ? "text-ok" : "text-warn"}`}>
          {sent.text}
        </p>
      )}
      <Problem error={answer.error} />
      {queue.isPending && (
        <p role="status" className="mt-2 text-sm text-muted">
          Loading what waits for you…
        </p>
      )}
      {queue.isError && hasNoQueue(queue.error) && (
        <p className="mt-2 text-sm text-muted">
          Your access to this organization does not include answering questions or deciding approvals, so nothing waits
          for you here.
        </p>
      )}
      {queue.isError && !hasNoQueue(queue.error) && (
        <p role="alert" className="my-2 text-sm text-danger">
          Could not load what waits for you: {queue.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void queue.refetch()}>
            Try again
          </button>
        </p>
      )}
      {failed.length > 0 && (
        <p role="alert" className="my-2 text-sm text-warn">
          Could not read your {failed.join(" and ")}, so this list is not complete.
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
                busy={answer.isPending}
                onAnswer={(option, text) => answer.mutate({ id: String(row.id), option, text })}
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
  onAnswer,
}: {
  row: NeedsYouRow;
  busy: boolean;
  onAnswer: (option: string | undefined, text: string) => void;
}) {
  // `#question-…` is what a question's link points to; the other cards must not
  // reuse the id of the approval's own card further down the page.
  const id = row.kind === "question" ? `question-${row.id}` : `needs-${row.kind}-${row.id}`;
  useEffect(() => {
    if (window.location.hash === `#${id}`) document.getElementById(id)?.scrollIntoView?.();
  }, [id]);
  const facts = [
    row.blocks ? (BLOCKS_LABEL[row.blocks] ?? row.blocks) : "Not said what it blocks",
    row.minutes ? `about ${row.minutes} min` : "no time estimate",
  ];
  return (
    <article id={id} aria-labelledby={`${id}-title`} className="rounded-lg border border-line bg-surface p-4">
      <h3 id={`${id}-title`} className="text-base font-semibold">
        <span className="chip">{KIND_LABEL[row.kind]}</span> <Words>{row.title}</Words>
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
      {row.kind === "approval" && (
        <p className="mt-3">
          <Link to="/approvals/$id" params={{ id: String(row.id) }} className="btn no-underline">
            Open approval #{row.id}
          </Link>
        </p>
      )}
      {row.kind === "task" && (
        <p className="mt-3">
          <Link to="/work" search={{ task: Number(row.id) }} className="btn no-underline">
            Open task #{row.id}
          </Link>
        </p>
      )}
      {row.question && <AnswerForm q={row.question} busy={busy} onAnswer={onAnswer} />}
    </article>
  );
}

function AnswerForm({
  q,
  busy,
  onAnswer,
}: {
  q: Question;
  busy: boolean;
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
          {busy ? "Sending…" : "Send answer"}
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
