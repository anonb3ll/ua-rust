// Capture a previously verified workflow run. The SDK's authenticated hub
// reads the forge. This example never records a check or changes its grade.
import { pathToFileURL } from "node:url";

class EvidenceError extends Error {}

function requireEvidence(condition, reason) {
  if (!condition) throw new EvidenceError(reason);
}

export async function captureRun(client, args) {
  const [task, repo, head, run, workflow, check = "ci"] = args;
  const taskId = Number(task);
  requireEvidence(
    (args.length === 5 || args.length === 6) &&
      args.every((arg) => typeof arg === "string") &&
      Number.isSafeInteger(taskId) && taskId > 0 && String(taskId) === task &&
      /^[a-z0-9_.-]{1,100}\/[a-z0-9_.-]{1,100}$/i.test(repo) &&
      /^[0-9a-f]{40}$/.test(head) &&
      /^[1-9][0-9]{0,14}$/.test(run) &&
      /^\.github\/workflows\/[a-z0-9_.-]+\.ya?ml$/i.test(workflow) &&
      /^[a-z0-9][a-z0-9_.:-]{0,63}$/.test(check),
    "Expected TASK OWNER/REPO FULL_SHA RUN_ID WORKFLOW_PATH [CHECK]",
  );

  const view = await client.callTool("coordination_manage", {
    action: "task_workflow_get",
    params: { task_id: taskId, head_sha: head },
  });
  // head_sha at the top level belongs to the resume capsule. The caller's
  // requested revision is judged_at_head, even if the capsule has moved.
  requireEvidence(
    view?.task_id === taskId && view.judged_at_head === head,
    "Wrong task or judged revision",
  );
  const matches = Array.isArray(view.checks)
    ? view.checks.filter((row) => row?.name === check) : [];
  requireEvidence(matches.length === 1, "Missing or ambiguous check");
  const [row] = matches;
  const ref = row.ref;
  const seen = row.verification?.observed;
  const sameRepo = (value) => typeof value === "string" && value.toLowerCase() === repo.toLowerCase();
  requireEvidence(
    row.head_sha === head && row.grade === "verified" &&
      row.verification?.verdict === "verified" && row.verified_scope === "run" &&
      ref?.kind === "ci_run" && ref.job === null && ref.ref === run && sameRepo(ref.repo) &&
      view.expected_jobs !== null && typeof view.expected_jobs === "object" &&
      !Array.isArray(view.expected_jobs) && !Object.hasOwn(view.expected_jobs, check),
    "Expected a verified whole-run reference for the reviewed commit",
  );
  requireEvidence(
    seen?.forge === "github" && seen.kind === "workflow_run" && seen.scope === "run" &&
      sameRepo(seen.repo) && seen.run_id === run && seen.workflow_path === workflow &&
      seen.head_sha === head && seen.status === "completed" &&
      ((seen.conclusion === "success" && row.outcome === "pass") ||
       (seen.conclusion === "failure" && row.outcome === "fail")),
    "Missing or contradictory Actions observation",
  );
  requireEvidence(
    typeof row.verified_at === "string" &&
      /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00$/.test(row.verified_at) &&
      Number.isFinite(Date.parse(row.verified_at)),
    "Missing verification time",
  );

  // Do not export the task capsule, agent notes, URLs or arbitrary forge text.
  return {
    source: "hub_verified_github_run",
    task_id: taskId,
    check,
    repo: repo.toLowerCase(),
    workflow_path: workflow,
    run_id: run,
    head_sha: head,
    conclusion: seen.conclusion,
    verified_at: row.verified_at,
    workflow_unchanged: typeof seen.workflow_unchanged === "boolean" ? seen.workflow_unchanged : null,
  };
}

async function main() {
  const { UA_HUB_URL: url, UA_HUB_TOKEN: bearerToken } = process.env;
  requireEvidence(url && bearerToken, "Set UA_HUB_URL and UA_HUB_TOKEN for the disposable hub");
  const { UnifiedAgentClient } = await import("@unified-agent/client");
  const client = new UnifiedAgentClient({ url, bearerToken });
  try {
    const evidence = await captureRun(client, process.argv.slice(2));
    console.log(JSON.stringify(evidence));
    if (evidence.conclusion !== "success") process.exitCode = 1;
  } finally {
    await client.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(error instanceof EvidenceError ? error.message : "Could not read the hub verification");
    process.exitCode = 2;
  });
}
