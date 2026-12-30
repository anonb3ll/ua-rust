import type { ApprovalDetailResponse } from "./approvals";

type DispatchApproval = Pick<ApprovalDetailResponse, "tool" | "payload" | "payload_complete" | "payload_omissions">;

function positiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function present(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Use only the node binding parked by dispatch_task. The task, node roster
 * and requester may have changed since the hub assembled this prompt.
 * Unknown shapes fall back to the page's original Arguments view.
 */
export function DispatchPreview({ approval }: { approval: DispatchApproval }) {
  const { tool, payload, payload_complete, payload_omissions } = approval;
  if (tool !== "dispatch_task" || payload_complete !== true || payload_omissions?.length) return null;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;

  const p = payload as Record<string, unknown>;
  const { task_id, run_id, agent, node, backend, node_cwd, node_timeout_s, prompt_source, prompt_sha256 } = p;
  if (
    !positiveInt(task_id) || !present(run_id) || !present(agent) || !present(node) ||
    !present(backend) || !present(node_cwd) || !positiveInt(node_timeout_s) ||
    !present(prompt_sha256) || !/^[0-9a-f]{64}$/.test(prompt_sha256)
  ) return null;

  const prompt = prompt_source === "task" ? p.prompt_text : prompt_source === "args" ? p.prompt : null;
  if (typeof prompt !== "string") return null;
  const bytes = new TextEncoder().encode(prompt).length;
  if (prompt_source === "task" && p.prompt_bytes !== bytes) return null;

  const reviewOnFinish = p.review_on_finish === true;
  const reviewerLabel = present(p.reviewer_label) ? p.reviewer_label.trim() : null;
  const cwdRealpath = present(p.cwd_realpath) ? p.cwd_realpath.trim() : null;

  return (
    <section aria-label="Node dispatch" className="min-w-0 rounded-md border border-line p-4 text-sm">
      <h2 className="font-semibold">Node dispatch</h2>
      <dl className="mt-3 grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[auto_minmax(0,1fr)] [&_dt]:text-muted [&_dd]:wrap-anywhere">
        <dt>Task</dt>
        <dd>#{task_id}</dd>
        <dt>Run ID</dt>
        <dd className="font-mono">{run_id}</dd>
        <dt>Agent</dt>
        <dd>{agent}</dd>
        <dt>Node</dt>
        <dd>{node}</dd>
        <dt>Backend</dt>
        <dd>{backend}</dd>
        <dt>Working directory</dt>
        <dd className="font-mono whitespace-pre-wrap">{node_cwd}</dd>
        {cwdRealpath && cwdRealpath !== node_cwd.trim() && (
          <>
            <dt>Resolved path</dt>
            <dd className="font-mono whitespace-pre-wrap">{cwdRealpath}</dd>
          </>
        )}
        <dt>Time limit</dt>
        <dd>{node_timeout_s} s</dd>
        {reviewOnFinish && (
          <>
            <dt>On finish</dt>
            <dd>
              Waits for review{reviewerLabel ? ` by ${reviewerLabel}` : ""} (accept or send back)
            </dd>
          </>
        )}
      </dl>
      <h3 className="mt-4 font-medium">
        {prompt_source === "task" ? "Prompt from task" : "Supplied prompt"}
        <span className="ml-2 text-xs text-muted">{bytes} {bytes === 1 ? "byte" : "bytes"}</span>
      </h3>
      <pre tabIndex={0} className="mt-2 max-h-72 overflow-auto rounded bg-raised p-3 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
        {prompt}
      </pre>
      <p className="mt-2 text-xs text-muted">
        Prompt SHA-256 <code className="wrap-anywhere">{prompt_sha256}</code>
      </p>
    </section>
  );
}
