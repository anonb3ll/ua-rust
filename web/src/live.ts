/** Live updates: ledger events tell the page which reads are out of date. */
import type { QueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { taskKeys } from "./tasks";

export type LiveState = "connecting" | "live" | "offline" | "signed-out";

/** The stream names each event after its channel, so each needs a listener. */
export const TASK_CHANNELS = [
  "created", "updated", "claimed", "claim_released", "completed", "commented", "deleted",
  "dependency_added", "dependency_removed", "hold", "untrusted_cleared", "workflow",
].map((c) => `agent.task.${c}`);

/**
 * A burst of events causes one refetch, not one per event. Each refetch is a
 * recorded tool call, so this also bounds what an open tab writes.
 */
const SETTLE_MS = 2000;

export function connectLive(client: QueryClient, onState: (s: LiveState) => void): () => void {
  const source = new EventSource("/api/events/stream?channel_prefix=agent.task.");
  let timer: ReturnType<typeof setTimeout> | undefined;
  let dropped = false;
  const refresh = () => {
    timer ??= setTimeout(() => {
      timer = undefined;
      void client.invalidateQueries({ queryKey: taskKeys.all });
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
  for (const channel of [...TASK_CHANNELS, "gap"]) source.addEventListener(channel, refresh);
  source.addEventListener("auth_revoked", () => {
    // A queued refetch would only fail with a 401 now.
    clearTimeout(timer);
    timer = undefined;
    source.close();
    onState("signed-out");
  });
  return () => {
    clearTimeout(timer);
    source.close();
  };
}

export function useLive(client: QueryClient): LiveState {
  const [state, setState] = useState<LiveState>("connecting");
  useEffect(() => connectLive(client, setState), [client]);
  return state;
}
