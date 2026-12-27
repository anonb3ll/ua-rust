import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { ApprovalPending } from "./api";
import { type OAuthSession, oauthKeys, oauthSessionsQuery, revokeOAuthSession } from "./oauth";
import { timeAgo } from "./time";

function clientLabel(s: OAuthSession): string {
  const name = s.client_name?.trim();
  return name && name.length > 0 ? name : s.client_id;
}

export function OAuthPage() {
  const queryClient = useQueryClient();
  const list = useQuery(oauthSessionsQuery());
  const [notice, setNotice] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const revoke = useMutation({
    mutationFn: (session: OAuthSession) => revokeOAuthSession(session.session_id),
    onMutate: (session) => {
      setNotice(null);
      setRevokingId(session.session_id);
    },
    onSuccess: (res, session) => {
      const label = clientLabel(session);
      if (res.revoked_sessions > 0) {
        setNotice(`Revoked ${label} (${session.identity}).`);
      } else {
        setNotice(`${label} (${session.identity}) was already revoked.`);
      }
      return queryClient.invalidateQueries({ queryKey: oauthKeys.all });
    },
    onSettled: () => {
      setRevokingId(null);
    },
  });

  const sessions = list.data?.sessions ?? [];
  const oauthDisabled = list.data?.oauth_enabled === false;
  const pendingApproval = revoke.error instanceof ApprovalPending ? revoke.error : null;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">OAuth sign-ins</h1>
          <p className="mt-1 text-sm text-muted">
            Active agent sign-ins for this organization. Revoking ends access and refresh tokens immediately.
          </p>
        </div>
        <button
          type="button"
          className="btn"
          disabled={list.isFetching}
          onClick={() => void list.refetch()}
        >
          {list.isFetching ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      {notice && (
        <p role="status" className="my-3 text-sm text-ok">
          {notice}
        </p>
      )}

      {revoke.error && (
        <p role="alert" className={`my-3 text-sm ${pendingApproval ? "text-warn" : "text-danger"}`}>
          {revoke.error.message}{" "}
          {pendingApproval && (
            <Link to="/approvals/$id" params={{ id: String(pendingApproval.approvalId) }}>
              Open the approval
            </Link>
          )}
        </p>
      )}

      {list.isError && (
        <p role="alert" className="my-4 text-danger">
          Could not {sessions.length ? "refresh" : "load"} OAuth sign-ins: {list.error.message}{" "}
          <button type="button" className="btn ml-2" onClick={() => void list.refetch()}>
            Try again
          </button>
        </p>
      )}

      {list.isPending ? (
        <p role="status">Loading OAuth sign-ins…</p>
      ) : sessions.length === 0 ? (
        !list.isError && (
          <p className="text-sm text-muted">
            {oauthDisabled ? "OAuth is not enabled on this hub." : "No active OAuth sign-ins."}
          </p>
        )
      ) : (
        <div className="overflow-x-auto rounded-md border border-line bg-surface">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-line text-muted">
                <th className="px-3 py-2 font-medium">Client</th>
                <th className="px-3 py-2 font-medium">Agent</th>
                <th className="px-3 py-2 font-medium">Scope</th>
                <th className="px-3 py-2 font-medium">Last use</th>
                <th className="px-3 py-2 font-medium">Signed in</th>
                <th className="px-3 py-2 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => {
                const label = clientLabel(s);
                const busy = revokingId === s.session_id && revoke.isPending;
                return (
                  <tr key={s.session_id} className="border-b border-line last:border-b-0 hover:bg-hover">
                    <td className="px-3 py-2 font-medium">{label}</td>
                    <td className="px-3 py-2">{s.identity}</td>
                    <td className="px-3 py-2">
                      <code>{s.scope}</code>
                    </td>
                    <td className="px-3 py-2 text-muted" title={s.last_used_at ?? undefined}>
                      {s.last_used_at ? timeAgo(s.last_used_at) : "Never"}
                    </td>
                    <td className="px-3 py-2 text-muted" title={s.created_at}>
                      {timeAgo(s.created_at)}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        type="button"
                        className="btn border-danger text-danger hover:bg-hover"
                        disabled={revoke.isPending}
                        aria-label={`Revoke ${label} for ${s.identity}`}
                        onClick={() => revoke.mutate(s)}
                      >
                        {busy ? "Revoking…" : "Revoke"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
