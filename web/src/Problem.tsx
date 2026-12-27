import { Link } from "@tanstack/react-router";
import { ApprovalPending } from "./api";

export function Problem({ error }: { error: Error | null }) {
  if (!error) return null;
  const pending = error instanceof ApprovalPending;
  return (
    <p role="alert" className={`my-2 text-sm ${pending ? "text-warn" : "text-danger"}`}>
      {error.message}{" "}
      {pending && (
        <Link to="/approvals/$id" params={{ id: String(error.approvalId) }}>
          Open the approval
        </Link>
      )}
    </p>
  );
}
