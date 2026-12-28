/** Live updates: ledger events tell the page which reads are out of date. */
import type { QueryClient, QueryKey } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { approvalKeys, resetApprovalsCache } from "./approvals";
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

/**
 * A burst of events causes one refetch, not one per event. Each refetch is a
 * recorded tool call, so this also bounds what an open tab writes.
 */
const SETTLE_MS = 2000;

/** Poll interval used when the SSE stream is offline. */
export const POLL_FALLBACK_MS = 10_000;

function connectStream(
  url: string,
  channels: readonly string[],
  queryKey: QueryKey,
  client: QueryClient,
  onState: (s: LiveState) => void,
): () => void {
  const source = new EventSource(url);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let dropped = false;
  const refresh = () => {
    timer ??= setTimeout(() => {
      timer = undefined;
      void client.invalidateQueries({ queryKey });
    }, SETTLE_MS);
  };
  source.onopen = () => {
    onState("live");
    // Events may have been missed while the stream was down.
    if (dropped) refresh();
    dropped = false;
  };
  source.onerror = () => {
    dropped = true;
    onState(source.readyState === EventSource.CLOSED ? "offline" : "connecting");
  };
  for (const channel of [...channels, "gap"]) source.addEventListener(channel, refresh);
  source.addEventListener("auth_revoked", () => {
    // A queued refetch would only fail with a 401 now.
    clearTimeout(timer);
    timer = undefined;
    source.close();
    resetApprovalsCache();
    client.setQueryData(["session"], null);
    client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
    onState("signed-out");
  });
  return () => {
    clearTimeout(timer);
    source.close();
  };
}

export function connectLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  return connectStream("/api/events/stream?channel_prefix=agent.task.", TASK_CHANNELS, taskKeys.all, client, onState);
}

export function connectApprovalsLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  return connectStream(
    "/api/events/stream?channel_prefix=agent.approval.",
    APPROVAL_CHANNELS,
    approvalKeys.all,
    client,
    onState,
  );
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
