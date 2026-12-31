/** Live updates: ledger events tell the page which reads are out of date. */
import type { QueryClient, QueryKey } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { agentsKeys } from "./agents";
import { approvalKeys, resetApprovalsCache } from "./approvals";
import { needsYouKey } from "./needsYou";
import { proposalKeys } from "./proposals";
import { taskKeys } from "./tasks";

export type LiveState = "connecting" | "live" | "offline" | "signed-out";

/** The stream names each event after its channel, so each needs a listener. */
export const TASK_CHANNELS = [
  "created", "updated", "claimed", "claim_released", "completed", "commented", "deleted",
  "dependency_added", "dependency_removed", "hold", "untrusted_cleared", "workflow",
].map((c) => `agent.task.${c}`);

export const APPROVAL_CHANNELS = [
  "requested", "resolved", "consumed", "refused", "pass_granted", "pass_revoked",
].map((c) => `agent.approval.${c}`);

export const QUESTION_CHANNELS = ["asked", "answered", "defaulted", "withdrawn"].map((c) => `agent.question.${c}`);

export const PROPOSAL_CHANNELS = [
  "filed",
  "item_approved",
  "item_rejected",
  "withdrawn",
  "start_approved",
  "start_spent",
  "start_ended",
  "starts_stopped",
].map((c) => `agent.work_proposal.${c}`);

/** The task events that can move a task into or out of a person's queue. */
export const QUEUE_TASK_CHANNELS = ["created", "updated", "claimed", "claim_released", "completed", "deleted"].map(
  (c) => `agent.task.${c}`,
);

export const AGENT_SESSION_CHANNELS = ["started", "ended", "reaped", "reopened"].map(
  (c) => `agent.session.${c}`,
);

export const AGENT_DISPATCH_CHANNELS = [
  "agent.dispatch.transition",
  "agent.workflow.finished",
] as const;

export const AGENT_NODE_CHANNELS = ["register", "reassign", "forget"].map((c) => `agent.node.${c}`);

export const AGENT_MESSAGE_CHANNELS = ["done", "handoff", "inform", "query", "request"].map(
  (c) => `agent.message.${c}`,
);

export const AGENT_MAILBOX_CHANNELS = ["agent.mailbox.read", "agent.mailbox.acked"] as const;

/**
 * A burst of events causes one refetch, not one per event. Each refetch is a
 * recorded tool call, so this also bounds what an open tab writes.
 */
const SETTLE_MS = 2000;

/** Agents change tasks all day, and few of the changes concern the person. */
const QUEUE_TASK_SETTLE_MS = 15_000;

/** Poll interval used when the SSE stream is offline. */
export const POLL_FALLBACK_MS = 10_000;

/** Which reads a set of channels puts out of date, and how long a burst may last. */
interface Refresh {
  channels: readonly string[];
  queryKey: QueryKey;
  settleMs?: number;
}

function connectStream(
  url: string,
  refreshes: readonly Refresh[],
  client: QueryClient,
  onState: (s: LiveState) => void,
): () => void {
  if (typeof EventSource === "undefined") {
    onState("offline");
    return () => {};
  }
  const source = new EventSource(url);
  const timers = new Map<Refresh, ReturnType<typeof setTimeout>>();
  let dropped = false;
  const refresh = (r: Refresh) => {
    if (timers.has(r)) return;
    const run = () => {
      timers.delete(r);
      void client.invalidateQueries({ queryKey: r.queryKey });
    };
    timers.set(r, setTimeout(run, r.settleMs ?? SETTLE_MS));
  };
  const refreshAll = () => refreshes.forEach(refresh);
  const clearTimers = () => {
    timers.forEach((t) => clearTimeout(t));
    timers.clear();
  };
  source.onopen = () => {
    onState("live");
    // Events may have been missed while the stream was down.
    if (dropped) refreshAll();
    dropped = false;
  };
  source.onerror = () => {
    dropped = true;
    onState(source.readyState === EventSource.CLOSED ? "offline" : "connecting");
  };
  for (const r of refreshes) {
    for (const channel of r.channels) source.addEventListener(channel, () => refresh(r));
  }
  source.addEventListener("gap", refreshAll);
  source.addEventListener("auth_revoked", () => {
    // A queued refetch would only fail with a 401 now.
    clearTimers();
    source.close();
    resetApprovalsCache();
    client.setQueryData(["session"], null);
    client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
    onState("signed-out");
  });
  return () => {
    clearTimers();
    source.close();
  };
}

export function connectLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  return connectStream(
    "/api/events/stream?channel_prefix=agent.task.",
    [{ channels: TASK_CHANNELS, queryKey: taskKeys.all }],
    client,
    onState,
  );
}

export function connectApprovalsLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  return connectStream(
    "/api/events/stream?channel_prefix=agent.approval.",
    [{ channels: APPROVAL_CHANNELS, queryKey: approvalKeys.all }],
    client,
    onState,
  );
}

/** One stream for the whole Needs you page: a browser allows few per host. */
export function connectNeedsYouLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  const refreshes = [
    { channels: APPROVAL_CHANNELS, queryKey: approvalKeys.all },
    { channels: QUESTION_CHANNELS, queryKey: needsYouKey },
    { channels: PROPOSAL_CHANNELS, queryKey: needsYouKey },
    { channels: QUEUE_TASK_CHANNELS, queryKey: needsYouKey, settleMs: QUEUE_TASK_SETTLE_MS },
  ];
  const channels = refreshes.flatMap((r) => r.channels).join(",");
  return connectStream(`/api/events/stream?channels=${channels}`, refreshes, client, onState);
}

/** One stream for the Agents screen: debounced invalidation with no polling loop. */
export function connectAgentsLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  const refreshes: Refresh[] = [
    {
      channels: [
        ...AGENT_SESSION_CHANNELS,
        ...AGENT_DISPATCH_CHANNELS,
        ...AGENT_NODE_CHANNELS,
        ...APPROVAL_CHANNELS,
        ...QUESTION_CHANNELS,
      ],
      queryKey: agentsKeys.board(),
    },
    { channels: QUEUE_TASK_CHANNELS, queryKey: agentsKeys.board(), settleMs: QUEUE_TASK_SETTLE_MS },
    {
      channels: QUEUE_TASK_CHANNELS,
      queryKey: agentsKeys.openTasks(),
      settleMs: QUEUE_TASK_SETTLE_MS,
    },
    {
      channels: ["agent.task.completed"],
      queryKey: agentsKeys.doneTasks(),
      settleMs: QUEUE_TASK_SETTLE_MS,
    },
    {
      channels: [...AGENT_MESSAGE_CHANNELS, ...AGENT_MAILBOX_CHANNELS],
      queryKey: agentsKeys.messagesAll(),
    },
  ];
  const channels = Array.from(new Set(refreshes.flatMap((r) => r.channels))).join(",");
  return connectStream(`/api/events/stream?channels=${channels}`, refreshes, client, onState);
}

export function useLive(client: QueryClient, enabled = true): LiveState {
  const [state, setState] = useState<LiveState>("connecting");
  useEffect(() => {
    if (!enabled) return;
    setState("connecting");
    return connectLive(client, setState);
  }, [client, enabled]);
  return state;
}

export function useApprovalsLive(client: QueryClient): LiveState {
  const [state, setState] = useState<LiveState>("connecting");
  useEffect(() => connectApprovalsLive(client, setState), [client]);
  return state;
}

export function useNeedsYouLive(client: QueryClient): LiveState {
  const [state, setState] = useState<LiveState>("connecting");
  useEffect(() => connectNeedsYouLive(client, setState), [client]);
  return state;
}

/** Live stream for one proposed plan detail page (`#3495`): refreshes on plan & start events. */
export function connectProposalLive(
  client: QueryClient,
  proposalId: string,
  onState: (s: LiveState) => void,
): () => void {
  const trimmed = proposalId.trim();
  const refreshes: Refresh[] = [
    { channels: PROPOSAL_CHANNELS, queryKey: proposalKeys.detail(trimmed) },
  ];
  const channels = PROPOSAL_CHANNELS.join(",");
  return connectStream(`/api/events/stream?channels=${channels}`, refreshes, client, onState);
}

export function useAgentsLive(client: QueryClient): LiveState {
  const [state, setState] = useState<LiveState>("connecting");
  useEffect(() => connectAgentsLive(client, setState), [client]);
  return state;
}

export function useProposalLive(client: QueryClient, proposalId: string): LiveState {
  const [state, setState] = useState<LiveState>("connecting");
  useEffect(() => {
    const trimmed = proposalId.trim();
    if (!trimmed) return;
    setState("connecting");
    return connectProposalLive(client, trimmed, setState);
  }, [client, proposalId]);
  return state;
}
