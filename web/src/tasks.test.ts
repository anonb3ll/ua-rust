import { describe, expect, it } from "vitest";
import { listArgs, parseWorkSearch } from "./tasks";
import { timeAgo } from "./time";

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
