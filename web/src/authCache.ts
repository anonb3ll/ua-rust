import type { QueryClient } from "@tanstack/react-query";
import { resetApprovalsCache } from "./approvals";

/**
 * Drop all loaded data except the session entry and mark the tab signed out.
 * Called once at the app cache boundary whenever any query, mutation, or live
 * stream receives HTTP 401 or `auth_revoked`.
 */
export function clearSignedOutCache(client: QueryClient): void {
  resetApprovalsCache();
  client.setQueryData(["session"], null);
  void client.cancelQueries({ predicate: (query) => query.queryKey[0] !== "session" });
  client.removeQueries({ predicate: (query) => query.queryKey[0] !== "session" });
}
