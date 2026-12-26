/** OAuth sign-in queries and single-grant revocation through `oauth_device_manage`. */
import { queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";

export interface OAuthSession {
  session_id: string;
  client_id: string;
  client_name: string | null;
  identity: string;
  approved_by: string;
  grant_type: string;
  scope: string;
  resource: string;
  created_at: string;
  live_until: string;
  last_used_at: string | null;
}

export interface OAuthSessionsPage {
  oauth_enabled: boolean;
  session_count: number;
  sessions: OAuthSession[];
}

export interface OAuthRevokeResult {
  ok: boolean;
  revoked_sessions: number;
  revoked_tokens: number;
  session_ids: string[];
}

export const oauthKeys = {
  all: ["oauth-sessions"] as const,
};

export function oauthSessionsQuery() {
  return queryOptions({
    queryKey: oauthKeys.all,
    queryFn: ({ signal }) => callTool<OAuthSessionsPage>("oauth_device_manage", { action: "list" }, signal),
  });
}

export function revokeOAuthSession(sessionId: string): Promise<OAuthRevokeResult> {
  return callTool<OAuthRevokeResult>("oauth_device_manage", {
    action: "revoke",
    session_id: sessionId,
  });
}
