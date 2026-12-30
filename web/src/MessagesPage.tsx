import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type FormEvent, useEffect, useState } from "react";
import {
  asInt,
  formatMessageRecipient,
  messagePreview,
  MESSAGES_READONLY_BANNER,
  type MessagesSearch,
  messagesListQuery,
  normalizeSenderKind,
  parseMessagesSearch,
} from "./coord";
import { asText, parseTaskId } from "./runs";

export function MessagesPage({
  search,
  onSearch,
}: {
  search: MessagesSearch;
  onSearch: (next: MessagesSearch) => void;
}) {
  const [agent, setAgent] = useState(search.agent ?? "");
  const [unread, setUnread] = useState(Boolean(search.unread));

  useEffect(() => {
    setAgent(search.agent ?? "");
    setUnread(Boolean(search.unread));
  }, [search.agent, search.unread]);

  const list = useQuery(messagesListQuery(search));

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    onSearch(parseMessagesSearch({ agent, unread: unread ? true : undefined }));
  }

  const unreadCount = asText(list.data?.unread);
  // Reverse newest-first matching `crates/ua-server/src/ui/coord.rs:384`.
  const rows = list.data?.messages ? [...list.data.messages].reverse() : [];

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Messages</h1>
          <p className="mt-1 text-sm text-muted">{MESSAGES_READONLY_BANNER}</p>
        </div>
        <div className="flex items-center gap-3">
          <a href="/ui/messages" className="text-sm">
            Classic view
          </a>
          <button
            type="button"
            className="btn"
            disabled={list.isFetching}
            onClick={() => void list.refetch()}
          >
            {list.isFetching ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <form
        aria-label="Filter messages"
        onSubmit={handleSubmit}
        className="mb-4 flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-3"
      >
        <label className="grid gap-1 text-xs text-muted">
          Mailbox (agent label)
          <input
            type="text"
            name="agent"
            className="field w-52"
            value={agent}
            placeholder="any"
            onChange={(e) => setAgent(e.target.value)}
          />
        </label>
        <label className="flex min-h-9 items-center gap-2 text-sm text-fg">
          <input
            type="checkbox"
            name="unread"
            checked={unread}
            onChange={(e) => setUnread(e.target.checked)}
          />
          <span>Unread only</span>
        </label>
        <button type="submit" className="btn btn-primary">
          Apply
        </button>
      </form>

      {list.isError && (
        <p role="alert" className="my-4 text-sm text-danger">
          {list.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void list.refetch()}>
            Try again
          </button>
        </p>
      )}

      {list.isPending ? (
        <p role="status" className="text-sm text-muted">
          Loading messages…
        </p>
      ) : !list.isError && list.data ? (
        <>
          {unreadCount !== "" && (
            <p className="mb-3 text-sm">
              Unread: <span className="chip">{unreadCount}</span>
            </p>
          )}
          {rows.length === 0 ? (
            <p className="my-4 text-sm text-muted">No messages.</p>
          ) : (
            <ol className="grid list-none gap-2 p-0">
              {rows.map((m, idx) => {
                const seq = asInt(m.seq);
                const read = asText(m.read_at).length > 0;
                const act = asText(m.act);
                const fromAgent = asText(m.from_agent);
                const senderKind = normalizeSenderKind(m.sender_kind);
                const to = formatMessageRecipient(m);
                const body = asText(m.body);
                const preview = messagePreview(body);
                const createdAt = asText(m.created_at);
                const taskId = parseTaskId(m.task_id);
                const trust =
                  m.trust && typeof m.trust === "object" ? asText(m.trust.level) : "";
                return (
                  <li
                    key={`${seq}-${idx}`}
                    className="rounded-lg border border-line bg-surface p-3"
                  >
                    <details>
                      <summary className="cursor-pointer text-sm">
                        {!read && (
                          <>
                            <span className="chip chip-warn">unread</span>{" "}
                          </>
                        )}
                        <span className="chip">{act}</span>{" "}
                        <strong>{fromAgent}</strong>
                        {senderKind && (
                          <>
                            {" "}
                            <span className="chip" data-sender-kind={senderKind}>
                              {senderKind}
                            </span>
                          </>
                        )}{" "}
                        → {to}: {preview}{" "}
                        <span className="text-muted">
                          · <time dateTime={createdAt || undefined}>{createdAt}</time> · seq{" "}
                          {seq}
                          {taskId !== null && (
                            <>
                              {" · task "}
                              <Link
                                to="/work"
                                search={{ task: taskId }}
                                onClick={(e) => e.stopPropagation()}
                              >
                                #{taskId}
                              </Link>
                            </>
                          )}
                        </span>
                      </summary>
                      <pre className="mt-2 overflow-x-auto rounded border border-line bg-raised p-2 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
                        {body}
                      </pre>
                      {trust && <p className="mt-2 text-xs text-muted">Trust: {trust}</p>}
                    </details>
                  </li>
                );
              })}
            </ol>
          )}
        </>
      ) : null}
    </>
  );
}
