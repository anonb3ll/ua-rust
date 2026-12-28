import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { captureRun } from "../../../examples/factory-ci-evidence.mjs";
import { UnifiedAgentClient } from "../src/client.ts";

const head = "a".repeat(40);
const other = "b".repeat(40);
const repo = "sample/project";
const path = ".github/workflows/ci.yml";
const run = "12345678901";
const args = ["42", repo, head, run, path];
const verifiedAt = "2026-01-01T00:00:00.123456+00:00";

// Mirrors check_public and view in ua-tools' continuity/workflow.rs and
// RunSeen::describe in ci.rs. The capsule has moved since this check ran.
function fixture() {
  const observed = {
    forge: "github", kind: "workflow_run", scope: "run", repo, run_id: run,
    head_sha: head, workflow_path: path, workflow_unchanged: true,
    status: "completed", conclusion: "success", name: "private workflow name",
  };
  const row = {
    name: "ci", head_sha: head, outcome: "pass", grade: "verified",
    verified_scope: "run", verified_at: verifiedAt, detail: "private check notes",
    ref: { kind: "ci_run", ref: run, repo, job: null },
    verification: { verdict: "verified", observed },
  };
  const view = {
    task_id: 42, head_sha: other, judged_at_head: head, expected_jobs: {},
    capsule: { goal: "private task text" }, checks: [row],
  };
  return { observed, row, view };
}

describe("factory CI evidence", () => {
  it("queries only the reviewed revision via the SDK and returns allowlisted fields", async () => {
    const { view } = fixture();
    const calls: unknown[] = [];
    const client = new UnifiedAgentClient({
      url: "https://hub.example.com/mcp",
      bearerToken: "fixture-token",
      fetch: async (_url, init) => {
        if (init?.method === "DELETE") return new Response(null, { status: 204 });
        const body = JSON.parse(init?.body as string);
        if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
        if (body.method === "initialize") {
          return Response.json(
            { jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } },
            { headers: { "mcp-session-id": "fixture" } },
          );
        }
        assert.equal(body.method, "tools/call");
        calls.push(body.params);
        return Response.json({ jsonrpc: "2.0", id: body.id, result: { structuredContent: view } });
      },
    });
    try {
      assert.deepEqual(await captureRun(client, args), {
        source: "hub_verified_github_run", task_id: 42, check: "ci", repo,
        workflow_path: path, run_id: run, head_sha: head, conclusion: "success",
        verified_at: verifiedAt, workflow_unchanged: true,
      });
      assert.deepEqual(calls, [{
        name: "coordination_manage",
        arguments: { action: "task_workflow_get", params: { task_id: 42, head_sha: head } },
      }]);
    } finally {
      await client.close();
    }
  });

  it("retains a verified failure and a changed workflow without claiming a pass", async () => {
    const { view, row, observed } = fixture();
    row.name = "build";
    row.outcome = "fail";
    observed.conclusion = "failure";
    observed.workflow_unchanged = false;
    const evidence = await captureRun({ callTool: async () => view }, [...args, "build"]);
    assert.equal(evidence.check, "build");
    assert.equal(evidence.conclusion, "failure");
    assert.equal(evidence.workflow_unchanged, false);
  });

  it("refuses invalid pins before calling the hub", async () => {
    for (const [index, value] of [
      [0, "0"], [0, "9007199254740993"], [1, "sample"], [2, "aaaaaaa"],
      [3, "1e2"], [4, "ci"], [5, "bad name"],
    ] as const) {
      const invalid = [...args];
      invalid[index] = value;
      await assert.rejects(captureRun({ callTool: () => assert.fail() }, invalid), /Expected TASK/);
    }
  });

  const cases: Record<string, (f: ReturnType<typeof fixture>) => void> = {
    "wrong task": ({ view }) => { view.task_id++; },
    "changed judged head": ({ view }) => { view.judged_at_head = other; },
    "missing check": ({ view }) => { view.checks = []; },
    "duplicate check": ({ view, row }) => { view.checks.push(row); },
    "stale grade": ({ row }) => { row.grade = "unknown"; },
    "agent attestation": ({ row }) => { row.grade = "attested"; },
    "mismatched verdict": ({ row }) => { row.verification.verdict = "mismatch"; },
    "different check head": ({ row }) => { row.head_sha = other; },
    "different reference": ({ row }) => { row.ref.ref = "99"; },
    "different reference repo": ({ row }) => { row.ref.repo = "other/project"; },
    "missing job bindings": ({ view }) => { Reflect.deleteProperty(view, "expected_jobs"); },
    "job binding": ({ view }) => { view.expected_jobs = { ci: "lint" }; },
    "job scope": ({ row }) => { row.verified_scope = "job"; },
    "missing verification time": ({ row }) => { row.verified_at = ""; },
    "missing observation": ({ row }) => { Reflect.deleteProperty(row.verification, "observed"); },
    "different forge": ({ observed }) => { observed.forge = "unknown"; },
    "observed job scope": ({ observed }) => { observed.scope = "job"; },
    "check run fallback": ({ observed }) => { observed.kind = "check_run"; },
    "different observed repo": ({ observed }) => { observed.repo = "other/project"; },
    "different observed run": ({ observed }) => { observed.run_id = "999"; },
    "different observed head": ({ observed }) => { observed.head_sha = other; },
    "different workflow": ({ observed }) => { observed.workflow_path = ".github/workflows/other.yml"; },
    "unfinished run": ({ observed }) => { observed.status = "in_progress"; },
    "skipped run": ({ observed }) => { observed.conclusion = "skipped"; },
    "contradicted outcome": ({ observed }) => { observed.conclusion = "failure"; },
  };
  for (const [name, change] of Object.entries(cases)) {
    it("rejects " + name, async () => {
      const data = fixture();
      change(data);
      await assert.rejects(captureRun({ callTool: async () => data.view }, args), { name: "Error" });
    });
  }
});
