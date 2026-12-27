import { describe, expect, it } from "vitest";
import {
  buildTaskUpdatePatch,
  draftFromTask,
  isUntrusted,
  listArgs,
  mergeServerDraft,
  parsePositiveTaskId,
  parseWorkSearch,
  reviewerHandoffPrompt,
  type TaskRecord,
  unclearableBlankedFields,
  writerHandoffPrompt,
} from "./tasks";
import { timeAgo } from "./time";

const sampleTask = (over: Partial<TaskRecord> = {}): TaskRecord => ({
  id: 7,
  title: "Ship parity",
  notes: "Full notes",
  status: "open",
  priority: "med",
  project: "demo",
  domain: "general",
  lane: "default",
  claimed_by: null,
  lock_expires_at: null,
  parent_id: null,
  next_owner: null,
  waiting_on: null,
  due_at: "2026-12-01",
  evidence_ref: "https://example.com/pr/1",
  branch: null,
  worktree_path: null,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-02T00:00:00Z",
  completed_at: null,
  untrusted: 0,
  ...over,
});

describe("parseWorkSearch", () => {
  it("keeps known filters and drops the rest", () => {
    expect(
      parseWorkSearch({ status: "doing", priority: "urgent", sort: "nope", view: "board", task: "7", extra: 1 }),
    ).toEqual({ status: "doing", view: "board", task: 7 });
  });
  it("reads a numeric search as text", () => {
    expect(parseWorkSearch({ q: 42 })).toEqual({ q: "42" });
  });
  it.each([0, -1, 1.5, "x", null])("refuses %s as a task id", (task) => {
    expect(parseWorkSearch({ task })).toEqual({});
  });
  it("accepts example=welcome and created flags and drops invalid values", () => {
    expect(parseWorkSearch({ example: "welcome", created: 1 })).toEqual({ example: "welcome", created: true });
    expect(parseWorkSearch({ created: "1" })).toEqual({ created: true });
    expect(parseWorkSearch({ created: true })).toEqual({ created: true });
    expect(parseWorkSearch({ created: "true" })).toEqual({ created: true });
    expect(parseWorkSearch({ example: "other", created: 0 })).toEqual({});
    expect(parseWorkSearch({ example: 123, created: false })).toEqual({});
    expect(parseWorkSearch({ created: "yes" })).toEqual({});
    expect(parseWorkSearch({ created: 2 })).toEqual({});
  });
});

describe("parsePositiveTaskId", () => {
  it("accepts positive integers and optionally strips one leading #", () => {
    expect(parsePositiveTaskId("42")).toBe(42);
    expect(parsePositiveTaskId("  7  ")).toBe(7);
    expect(parsePositiveTaskId("#42", false)).toBeNull();
    expect(parsePositiveTaskId("#42", true)).toBe(42);
    expect(parsePositiveTaskId("  #9  ", true)).toBe(9);
  });
  it.each(["", "0", "-1", "1.5", "abc", "##5", "#0", "#-2"])("rejects %j", (raw) => {
    expect(parsePositiveTaskId(raw, true)).toBeNull();
  });
});

describe("buildTaskUpdatePatch", () => {
  it("returns null for a no-op edit", () => {
    const t = sampleTask();
    expect(
      buildTaskUpdatePatch(t, {
        title: t.title,
        status: t.status,
        priority: t.priority,
        project: t.project,
        lane: t.lane,
        due_at: t.due_at ?? "",
        evidence_ref: t.evidence_ref ?? "",
      }),
    ).toBeNull();
  });

  it("includes only changed fields", () => {
    const t = sampleTask();
    expect(
      buildTaskUpdatePatch(t, {
        title: "Updated title",
        status: t.status,
        priority: "high",
        project: t.project,
        lane: "dispatch-ready",
        due_at: t.due_at ?? "",
        evidence_ref: t.evidence_ref ?? "",
      }),
    ).toEqual({
      id: 7,
      title: "Updated title",
      priority: "high",
      lane: "dispatch-ready",
    });
  });

  it("sends clear_due_at=true and omits due_at when clearing a non-empty due_at", () => {
    const t = sampleTask({ due_at: "2026-12-01" });
    const patch = buildTaskUpdatePatch(t, {
      title: t.title,
      status: t.status,
      priority: t.priority,
      project: t.project,
      lane: t.lane,
      due_at: "   ",
      evidence_ref: t.evidence_ref ?? "",
    });
    expect(patch).toEqual({ id: 7, clear_due_at: true });
    expect("due_at" in (patch ?? {})).toBe(false);
  });

  it("sends due_at without clear_due_at when setting or changing a due date", () => {
    const t = sampleTask({ due_at: null });
    expect(
      buildTaskUpdatePatch(t, {
        title: t.title,
        status: t.status,
        priority: t.priority,
        project: t.project,
        lane: t.lane,
        due_at: "2026-12-15",
        evidence_ref: t.evidence_ref ?? "",
      }),
    ).toEqual({ id: 7, due_at: "2026-12-15" });
  });
  it("keeps edited fields and adopts untouched fields on live server refresh", () => {
    const base = draftFromTask(sampleTask());
    const draft = { ...base, title: "Unsaved title" };
    const nextBase = { ...base, status: "doing" as const, priority: "high" as const };
    expect(mergeServerDraft(draft, base, nextBase)).toEqual({
      ...nextBase,
      title: "Unsaved title",
    });
  });

  it("reports unclearable blanked fields explicitly", () => {
    const base = sampleTask({ project: "demo", lane: "default", evidence_ref: "pr#12" });
    expect(unclearableBlankedFields(base, { ...draftFromTask(base), evidence_ref: "  ", lane: "" })).toEqual([
      "Lane",
      "Evidence",
    ]);
  });
});

describe("isUntrusted", () => {
  it("normalizes boolean and integer flags", () => {
    expect(isUntrusted({ untrusted: 1 })).toBe(true);
    expect(isUntrusted({ untrusted: true })).toBe(true);
    expect(isUntrusted({ untrusted: 0 })).toBe(false);
    expect(isUntrusted({ untrusted: false })).toBe(false);
  });
});

describe("handoff prompts", () => {
  it("reference only the task id, session_packet and task_comment", () => {
    expect(writerHandoffPrompt(42)).toContain("#42");
    expect(writerHandoffPrompt(42)).toContain("session_packet");
    expect(writerHandoffPrompt(42)).toContain("task_comment");
    expect(reviewerHandoffPrompt(42)).toContain("#42");
    expect(reviewerHandoffPrompt(42)).toContain("session_packet");
    expect(reviewerHandoffPrompt(42)).toContain("task_comment");
  });
});

describe("listArgs", () => {
  it("lists unfinished work by default and pages with the cursor", () => {
    expect(listArgs({}, "c1")).toEqual({ status: "unfinished", fields: "compact", limit: 200, cursor: "c1" });
  });
  it("sends no cursor with a ranked search, which task_list refuses", () => {
    expect(listArgs({ q: "note" }, "c1")).toEqual({
      status: "unfinished",
      fields: "compact",
      limit: 100,
      query: "note",
    });
  });
});

it("timeAgo rounds down and passes through what it cannot read", () => {
  const now = Date.parse("2026-01-02T00:00:00Z");
  expect(timeAgo("2026-01-01T21:10:00Z", now)).toBe("2 hours ago");
  expect(timeAgo("2026-01-01T23:59:50Z", now)).toBe("just now");
  expect(timeAgo("soon", now)).toBe("soon");
});
