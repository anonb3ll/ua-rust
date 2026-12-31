import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { connectNeedsYouLive } from "./live";
import { NeedsYouQueue } from "./NeedsYouQueue";
import type { NeedsYouResponse, NeedsYouRow } from "./needsYou";

const question = (over: Partial<NeedsYouRow> = {}): NeedsYouRow => ({
  kind: "question",
  id: "Q1",
  title: "Keep the old parser?",
  from: "builder-1",
  why: "Two formats depend on it.",
  recommendation: "Drop it",
  blocks: "all",
  minutes: 5,
  created_at: "2026-12-20T12:00:00Z",
  link: "/ui/app/approvals#question-Q1",
  question: {
    question_id: "Q1",
    asked_by: "builder-1",
    question: "Keep the old parser?",
    why: "Two formats depend on it.",
    options: [
      { key: "keep", label: "Keep both", effect: "More code" },
      { key: "drop", label: "Drop it" },
    ],
    recommended: "drop",
  },
  ...over,
});

const bare = (kind: "approval" | "task", id: number, title: string): NeedsYouRow => ({
  kind,
  id,
  title,
  from: null,
  why: null,
  recommendation: null,
  blocks: null,
  minutes: null,
  created_at: "2026-12-20T12:00:00Z",
  link: "",
});

const reviewTask = (over: Partial<NeedsYouRow> = {}): NeedsYouRow => ({
  kind: "task",
  id: 77,
  title: "Ship parser cleanup",
  from: "builder-1",
  why: "review of finished run run-77-r2",
  created_at: "2026-12-30T10:00:00Z",
  link: "/ui/app/work?task=77",
  status: "waiting_review",
  evidence_ref: "pr#902@deadbeef",
  waiting_review_run_id: "run-77-r2",
  review_generation: 3,
  reviewer_label: "owner-1",
  task_run_index: 2,
  task_run_count: 2,
  ...over,
});

const queueOf = (rows: NeedsYouRow[]): NeedsYouResponse => ({
  rows,
  total: rows.length,
  complete: true,
  sources: {},
});

let queue: [number, unknown];
let answer: [number, unknown];
let answers: Record<string, unknown>[];

beforeEach(() => {
  queue = [200, queueOf([question(), bare("approval", 7, "task_delete"), bare("task", 42, "Sign the form")])];
  answer = [200, { delivered: { to_agent: "builder-1" } }];
  answers = [];
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    if (url === "/api/session") return Response.json({ identity: "operator", csrf_token: "csrf-tok-1" });
    const body = JSON.parse(String(init?.body)) as { action: string; params: Record<string, unknown> };
    if (body.action === "question_answer") answers.push(body.params);
    const [status, data] = body.action === "question_answer" ? answer : queue;
    return Response.json(data, { status });
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const root = createRootRoute({ component: () => <NeedsYouQueue pollMs={false} /> });
  const router = createRouter({ routeTree: root, history: createMemoryHistory() });
  render(
    <QueryClientProvider client={client}>
      {/* The test tree has none of the app's routes. */}
      <RouterProvider router={router as never} />
    </QueryClientProvider>,
  );
}

it("lists each kind in the hub's order and shows what nobody said as missing", async () => {
  show();
  expect(await screen.findByRole("heading", { name: "Waiting for you (3)" })).toBeTruthy();
  const cards = await screen.findAllByRole("article");
  expect(cards.map((c) => within(c).getByRole("heading").textContent)).toEqual([
    "Question Keep the old parser?",
    "Approval task_delete",
    "Task Sign the form",
  ]);
  expect(cards[0]!.textContent).toContain("Blocks all of the agent's work · about 5 min");
  expect(cards[1]!.textContent).toContain("Not said what it blocks · no time estimate");
  expect(cards[1]!.textContent).toContain("No reason given.");
  expect(within(cards[1]!).getByRole("link", { name: "Open approval #7" }).getAttribute("href")).toBe("/approvals/7");
  expect(within(cards[2]!).getByRole("link", { name: "Open task #42" }).getAttribute("href")).toBe("/work?task=42");
  // An approval is decided on its own page, never from this list.
  expect(screen.queryByRole("button", { name: /approve|deny/i })).toBeNull();
  // An agent's words keep their text direction to themselves.
  expect(screen.getByText("Two formats depend on it.").tagName).toBe("BDI");
});

it("answers a question in place and says who was told", async () => {
  show();
  const send = await screen.findByRole("button", { name: "Send answer" });
  expect((send as HTMLButtonElement).disabled).toBe(true);
  // The recommendation is marked, not chosen for the person.
  expect(screen.getAllByRole("radio").every((r) => !(r as HTMLInputElement).checked)).toBe(true);
  expect(screen.getByText("The agent recommends this")).toBeTruthy();

  fireEvent.click(screen.getByRole("radio", { name: /Keep both/ }));
  fireEvent.change(screen.getByRole("textbox"), { target: { value: " for now " } });
  queue = [200, queueOf([])];
  fireEvent.click(send);
  expect(await screen.findByText("Answer sent to builder-1.")).toBeTruthy();
  expect(answers).toEqual([{ question_id: "Q1", option: "keep", text: "for now" }]);
  expect(await screen.findByText("Nothing waits for you.")).toBeTruthy();
});

it("says so when nobody was told, and when the question closed first", async () => {
  answer = [200, { delivered: null, not_delivered: "nobody was told: the agent no longer exists" }];
  show();
  fireEvent.click(await screen.findByRole("radio", { name: /Drop it/ }));
  fireEvent.click(screen.getByRole("button", { name: "Send answer" }));
  const saved = await screen.findByText(/Answer saved, but nobody was told: the agent no longer exists/);
  expect(saved.className).toContain("text-warn");

  // The card goes with the refetch; the reason stays.
  answer = [409, { message: 'question Q1 is already defaulted: the agent took its default "drop"' }];
  queue = [200, queueOf([])];
  await waitFor(() => expect((screen.getByRole("button", { name: "Send answer" }) as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(screen.getByRole("button", { name: "Send answer" }));
  expect(await screen.findByText("Nothing waits for you.")).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("already defaulted");
});

it("never shows a short list as the whole one", async () => {
  queue = [
    200,
    {
      rows: [bare("task", 42, "Sign the form")],
      total: null,
      complete: false,
      sources: { approvals: { total: 0, shown: 0 }, questions: { error: "could not be read" }, tasks: { total: 9, shown: 1 } },
    },
  ];
  show();
  expect(await screen.findByRole("heading", { name: "Waiting for you (1+)" })).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("Could not read your questions");
  expect(screen.getByText("Showing the first 1 of 9 tasks.")).toBeTruthy();

  cleanup();
  queue = [200, { rows: [], total: null, complete: false, sources: { tasks: { error: "could not be read" } } }];
  show();
  expect((await screen.findByRole("alert")).textContent).toContain("Could not read your tasks");
  expect(screen.queryByText("Nothing waits for you.")).toBeNull();

  cleanup();
  queue = [403, { message: "only a verified person has a needs-you queue" }];
  show();
  expect((await screen.findByRole("alert")).textContent).toContain("only a verified person");
});

it.each(["role_read_only", "profile_denied", "action_denied"])(
  "says that nothing waits for a person who may only read (%s), without an error or a retry",
  async (reason_code) => {
    queue = [403, { error: "refused", reason_code }];
    show();
    expect(
      await screen.findByText(
        "Your access to this organization does not include answering questions, reviewing tasks, or deciding approvals and plans, so nothing waits for you here.",
      ),
    ).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  },
);

it("explains when the organization is suspended without an error or retry", async () => {
  queue = [403, { error: "refused", reason_code: "organization_suspended" }];
  show();
  expect(
    await screen.findByText("This organization is suspended, so what waits for you cannot be loaded."),
  ).toBeTruthy();
  expect(screen.queryByText(/nothing waits for you here/)).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
});

it("refreshes the queue from one stream, and less often for tasks", () => {
  vi.useFakeTimers();
  const sources: (EventTarget & { url: string; close: () => void })[] = [];
  vi.stubGlobal(
    "EventSource",
    class extends EventTarget {
      constructor(readonly url: string) {
        super();
        sources.push(this);
      }
      close() {}
    },
  );
  const client = new QueryClient();
  const invalidate = vi.spyOn(client, "invalidateQueries");
  const stop = connectNeedsYouLive(client, () => {});
  expect(sources).toHaveLength(1);
  const source = sources[0]!;
  for (const c of [
    "agent.approval.requested",
    "agent.question.asked",
    "agent.work_proposal.filed",
    "agent.work_proposal.start_approved",
    "agent.work_proposal.starts_stopped",
    "agent.task.updated",
  ]) {
    expect(source.url).toContain(c);
  }

  source.dispatchEvent(new Event("agent.question.asked"));
  source.dispatchEvent(new Event("agent.question.answered"));
  source.dispatchEvent(new Event("agent.task.updated"));
  vi.advanceTimersByTime(2500);
  expect(invalidate.mock.calls).toEqual([[{ queryKey: ["approvals", "needs-you"] }]]);
  vi.advanceTimersByTime(15_000);
  expect(invalidate).toHaveBeenCalledTimes(2);

  source.dispatchEvent(new Event("agent.task.updated"));
  stop();
  vi.advanceTimersByTime(20_000);
  expect(invalidate).toHaveBeenCalledTimes(2);
});

it("renders Accept and Send back bound to waiting_review_run_id and review_generation (#3468)", async () => {
  const calls: Array<{ action: string; params: Record<string, unknown>; csrf: string | undefined }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/session") {
        return Response.json({ identity: "owner-1", csrf_token: "csrf-review-1" });
      }
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        action: string;
        params: Record<string, unknown>;
      };
      const headers = new Headers(init?.headers);
      calls.push({ ...body, csrf: headers.get("x-csrf-token") ?? undefined });
      if (body.action === "needs_you") {
        return new Response(
          JSON.stringify({
            rows: [
              {
                kind: "task",
                id: 77,
                title: "Ship parser cleanup",
                from: "builder-1",
                why: "review of finished run run-77-r2",
                created_at: "2026-12-30T10:00:00Z",
                link: "/ui/app/work?task=77",
                status: "waiting_review",
                evidence_ref: "pr#902@deadbeef",
                waiting_review_run_id: "run-77-r2",
                review_generation: 3,
                reviewer_label: "owner-1",
                task_run_index: 2,
                task_run_count: 2,
              },
            ],
            total: 1,
            complete: true,
            sources: { tasks: { total: 1, shown: 1 } },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (body.action === "task_review_send_back") {
        return new Response(
          JSON.stringify({
            ok: true,
            task_id: 77,
            run_id: "run-77-r2",
            status: "open",
            review_generation: 4,
            next_owner: "builder-1",
            comment_id: 12,
            message_id: "msg-12",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (body.action === "task_review_accept") {
        return new Response(
          JSON.stringify({
            ok: true,
            task_id: 77,
            run_id: "run-77-r2",
            status: "done",
            review_generation: 4,
            completed_at: "2026-12-30T10:05:00Z",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }),
  );

  show();
  expect(await screen.findByText(/run 2 of 2/)).toBeTruthy();
  const technicalDetails = screen.getByText("Technical details").closest("details");
  expect(technicalDetails).not.toBeNull();
  expect(technicalDetails!.open).toBe(false);
  expect(within(technicalDetails!).getByText("pr#902@deadbeef")).toBeTruthy();

  // Send back requires a non-empty note.
  fireEvent.click(screen.getByRole("button", { name: "Send back" }));
  fireEvent.click(screen.getByRole("button", { name: "Confirm send back" }));
  expect(await screen.findByText(/Add a note explaining what needs to change/)).toBeTruthy();
  expect(calls.filter((c) => c.action === "task_review_send_back")).toHaveLength(0);

  fireEvent.change(screen.getByLabelText(/Note for the agent/i), {
    target: { value: "Please add an edge-case test." },
  });
  fireEvent.click(screen.getByRole("button", { name: "Confirm send back" }));
  expect(await screen.findByText(/Sent task #77 back to builder-1/)).toBeTruthy();
  expect(calls.find((c) => c.action === "task_review_send_back")?.params).toEqual({
    task_id: 77,
    run_id: "run-77-r2",
    review_generation: 3,
    note: "Please add an edge-case test.",
  });

  expect(calls.find((c) => c.action === "task_review_send_back")?.csrf).toBe("csrf-review-1");
  expect(screen.queryByLabelText(/Note for the agent/i)).toBeNull();

  // Accept binds exact run_id and review_generation.
  fireEvent.click(screen.getByRole("button", { name: "Accept" }));
  expect(await screen.findByText(/Accepted task #77/)).toBeTruthy();
  expect(calls.find((c) => c.action === "task_review_accept")?.params).toEqual({
    task_id: 77,
    run_id: "run-77-r2",
    review_generation: 3,
  });
  expect(calls.find((c) => c.action === "task_review_accept")?.csrf).toBe("csrf-review-1");
});

it("shows non-empty, empty, and refused node receipt answers directly in NeedsYou review rows (#3486)", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/session") {
        return Response.json({ identity: "owner-1", csrf_token: "csrf-review-2" });
      }
      const tool = url.replace("/api/tools/", "");
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (tool === "coordination_manage" && body.action === "needs_you") {
        return Response.json({
          rows: [
            {
              kind: "task",
              id: 81,
              title: "With answer",
              from: "builder-1",
              why: "review of finished run run-81-r1",
              created_at: "2026-12-30T16:25:00Z",
              link: "/ui/app/work?task=81",
              status: "waiting_review",
              evidence_ref: "node:Desktop:nd-1111111111111111",
              waiting_review_run_id: "run-81-r1",
              review_generation: 1,
              reviewer_label: "owner-1",
              task_run_index: 1,
              task_run_count: 1,
            },
            {
              kind: "task",
              id: 82,
              title: "Without answer",
              from: "builder-1",
              why: "review of finished run run-82-r1",
              created_at: "2026-12-30T16:26:00Z",
              link: "/ui/app/work?task=82",
              status: "waiting_review",
              evidence_ref: "node:Desktop:nd-2222222222222222",
              waiting_review_run_id: "run-82-r1",
              review_generation: 1,
              reviewer_label: "owner-1",
              task_run_index: 1,
              task_run_count: 1,
            },
            {
              kind: "task",
              id: 83,
              title: "Refused receipt",
              from: "builder-1",
              why: "review of finished run run-83-r1",
              created_at: "2026-12-30T16:27:00Z",
              link: "/ui/app/work?task=83",
              status: "waiting_review",
              evidence_ref: "node:Desktop:nd-3333333333333333",
              waiting_review_run_id: "run-83-r1",
              review_generation: 1,
              reviewer_label: "owner-1",
              task_run_index: 1,
              task_run_count: 1,
            },
          ],
          total: 3,
          complete: true,
          sources: { tasks: { total: 3, shown: 3 } },
        });
      }
      if (tool === "node_items" && body.item_id === "nd-1111111111111111") {
        return Response.json({
          item: {
            item_id: "nd-1111111111111111",
            status: "finished",
            receipt: {
              status: "finished",
              text: "<b>Escaped summary</b>\nUpdated parser tests.",
              exit_code: 0,
              files_modified: ["web/src/NeedsYouQueue.tsx"],
              truncated: false,
            },
          },
        });
      }
      if (tool === "node_items" && body.item_id === "nd-2222222222222222") {
        return Response.json({
          item: {
            item_id: "nd-2222222222222222",
            status: "finished",
            receipt: {
              status: "finished",
              text: "",
              exit_code: 0,
              backend_status: "success",
              files_modified: [],
              truncated: false,
            },
          },
        });
      }
      if (tool === "node_items" && body.item_id === "nd-3333333333333333") {
        return Response.json({ message: "node_items is not in this profile" }, { status: 403 });
      }
      if (tool === "coordination_manage" && body.action === "task_review_accept") {
        const params = body.params as Record<string, unknown>;
        return Response.json({
          ok: true,
          task_id: params.task_id,
          run_id: params.run_id,
          status: "done",
          review_generation: 2,
          completed_at: "2026-12-30T16:30:00Z",
        });
      }
      return Response.json({}, { status: 200 });
    }),
  );

  show();
  const cards = await screen.findAllByRole("article");
  expect(cards).toHaveLength(3);

  // 1. Non-empty answer rendered as plain text with exit code and files changed.
  const cardWithAnswer = cards[0]!;
  expect(await within(cardWithAnswer).findByText("1 file changed")).toBeTruthy();
  expect(within(cardWithAnswer).getByText("exit code 0")).toBeTruthy();
  expect(cardWithAnswer.querySelector("pre")!.textContent).toBe("<b>Escaped summary</b>\nUpdated parser tests.");
  expect(cardWithAnswer.querySelector("b")).toBeNull();

  // 2. Empty answer renders exact message next to enabled Accept / Send back buttons.
  const cardEmpty = cards[1]!;
  expect(await within(cardEmpty).findByText("This run finished without an answer.")).toBeTruthy();
  expect(within(cardEmpty).getByText("0 files changed")).toBeTruthy();
  expect((within(cardEmpty).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(false);
  expect((within(cardEmpty).getByRole("button", { name: "Send back" }) as HTMLButtonElement).disabled).toBe(false);

  // 3. Refused node_items shows plain notice and keeps Accept working below.
  const cardRefused = cards[2]!;
  const alert = await within(cardRefused).findByRole("alert");
  expect(alert.textContent).toContain("node_items is not in this profile");
  expect(alert.textContent).toContain("You can still accept or send back below.");
  fireEvent.click(within(cardRefused).getByRole("button", { name: "Accept" }));
  expect(await screen.findByText(/Accepted task #83/)).toBeTruthy();
});

it("disables Accept and Send back with a pre-click profile hint when the session profile lacks review capabilities (#3483)", async () => {
  const actions: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/session") {
        return Response.json({
          identity: "operator",
          kind: "human",
          verified: true,
          auth: "cookie",
          org_id: "default",
          hub_owner: true,
          csrf_token: "csrf-op-1",
          profile: "operator",
          enforce_profile: true,
          ui_capabilities: {
            dispatch_task: false,
            dispatch_cancel: true,
            task_add: false,
            task_update: false,
            message_send: false,
            task_review_accept: false,
            task_review_send_back: false,
          },
        });
      }
      const body = JSON.parse(String(init?.body ?? "{}")) as { action: string };
      actions.push(body.action);
      return Response.json({
        rows: [
          {
            kind: "task",
            id: 88,
            title: "Review awaiting coordinator profile",
            from: "builder-1",
            why: "review of finished run run-88-r1",
            created_at: "2026-12-30T10:00:00Z",
            link: "/ui/app/work?task=88",
            status: "waiting_review",
            waiting_review_run_id: "run-88-r1",
            review_generation: 1,
            reviewer_label: "operator",
          },
        ],
        total: 1,
        complete: true,
        sources: { tasks: { total: 1, shown: 1 } },
      });
    }),
  );

  show();
  const acceptBtn = (await screen.findByRole("button", { name: "Accept" })) as HTMLButtonElement;
  const sendBackBtn = screen.getByRole("button", { name: "Send back" }) as HTMLButtonElement;
  await waitFor(() => {
    expect(acceptBtn.disabled).toBe(true);
    expect(sendBackBtn.disabled).toBe(true);
  });
  const note = document.querySelector('[data-slot="review-profile-note"]');
  expect(note?.textContent).toContain("operator");
  expect(note?.textContent).toContain("task_update");
  expect(note?.textContent).toContain('[profiles] operator = "coordinator"');

  fireEvent.click(acceptBtn);
  fireEvent.click(sendBackBtn);
  expect(actions.includes("task_review_accept")).toBe(false);
  expect(actions.includes("task_review_send_back")).toBe(false);
});

it("explains Accept and Send back only when the person may use at least one of them", async () => {
  const explanation = "Accept marks this task done. Send back returns it to the agent with your note.";
  const mockSession = (caps: { task_review_accept: boolean; task_review_send_back: boolean }) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url === "/api/session") {
          return Response.json({
            identity: "operator",
            csrf_token: "csrf-1",
            profile: "operator",
            ui_capabilities: caps,
          });
        }
        return Response.json(queueOf([reviewTask()]));
      }),
    );
  };

  // Both allowed: explanation is shown.
  mockSession({ task_review_accept: true, task_review_send_back: true });
  show();
  expect(await screen.findByText(explanation)).toBeTruthy();

  // Only one allowed: explanation is still shown.
  cleanup();
  mockSession({ task_review_accept: true, task_review_send_back: false });
  show();
  const sendBackOnly = (await screen.findByRole("button", { name: "Send back" })) as HTMLButtonElement;
  await waitFor(() => expect(sendBackOnly.disabled).toBe(true));
  expect(screen.getByText(explanation)).toBeTruthy();

  // Neither allowed: explanation is hidden.
  cleanup();
  mockSession({ task_review_accept: false, task_review_send_back: false });
  show();
  const acceptNone = (await screen.findByRole("button", { name: "Accept" })) as HTMLButtonElement;
  await waitFor(() => expect(acceptNone.disabled).toBe(true));
  expect(screen.queryByText(explanation)).toBeNull();
});

it("changes busy text only on the clicked button while disabling other cards' actions", async () => {
  const pending: Array<() => void> = [];
  const defer = (data: unknown) =>
    new Promise<Response>((resolve) => {
      pending.push(() => resolve(Response.json(data)));
    });

  const rows: NeedsYouRow[] = [
    reviewTask({ id: 77, title: "First review", waiting_review_run_id: "run-77-r1", review_generation: 1 }),
    reviewTask({ id: 78, title: "Second review", waiting_review_run_id: "run-78-r1", review_generation: 1 }),
    question({
      id: "Q1",
      title: "First question",
      question: { ...question().question!, question_id: "Q1" },
    }),
    question({
      id: "Q2",
      title: "Second question",
      question: { ...question().question!, question_id: "Q2" },
    }),
  ];

  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/session") {
        return Response.json({ identity: "owner-1", csrf_token: "csrf-busy-1" });
      }
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        action: string;
        params: Record<string, unknown>;
      };
      if (body.action === "needs_you") return Response.json(queueOf(rows));
      if (body.action === "task_review_accept") {
        return defer({
          ok: true,
          task_id: body.params.task_id,
          run_id: body.params.run_id,
          status: "done",
          review_generation: 2,
          completed_at: "2026-12-30T10:05:00Z",
        });
      }
      if (body.action === "task_review_send_back") {
        return defer({
          ok: true,
          task_id: body.params.task_id,
          run_id: body.params.run_id,
          status: "open",
          review_generation: 2,
          next_owner: "builder-1",
          comment_id: 1,
          message_id: "msg-1",
        });
      }
      if (body.action === "question_answer") {
        return defer({ delivered: { to_agent: "builder-1" } });
      }
      return Response.json({});
    }),
  );

  show();
  const cards = await screen.findAllByRole("article");
  expect(cards).toHaveLength(4);
  const task1 = cards[0]!;
  const task2 = cards[1]!;
  const q1 = cards[2]!;
  const q2 = cards[3]!;

  // 1. Accepting task #77 updates only task #77's Accept button.
  fireEvent.click(within(task1).getByRole("button", { name: "Accept" }));
  const acceptingBtn = (await within(task1).findByRole("button", { name: "Accepting…" })) as HTMLButtonElement;
  await waitFor(() => expect(pending).toHaveLength(1));
  expect(acceptingBtn.disabled).toBe(true);
  expect((within(task1).getByRole("button", { name: "Send back" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task2).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task2).getByRole("button", { name: "Send back" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(q1).getByRole("button", { name: "Send answer" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(q2).getByRole("button", { name: "Send answer" }) as HTMLButtonElement).disabled).toBe(true);
  pending.shift()!();
  expect(await screen.findByText(/Accepted task #77/)).toBeTruthy();
  await waitFor(() =>
    expect((within(task1).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(false),
  );

  // 2. Sending back task #77 updates only task #77's Confirm send back button.
  fireEvent.click(within(task1).getByRole("button", { name: "Send back" }));
  fireEvent.change(within(task1).getByLabelText(/Note for the agent/i), {
    target: { value: "Add error handling." },
  });
  fireEvent.click(within(task1).getByRole("button", { name: "Confirm send back" }));
  const sendingBackBtn = (await within(task1).findByRole("button", {
    name: "Sending back…",
  })) as HTMLButtonElement;
  await waitFor(() => expect(pending).toHaveLength(1));
  expect(sendingBackBtn.disabled).toBe(true);
  expect((within(task1).getByRole("button", { name: "Cancel" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task1).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task1).getByRole("button", { name: "Send back" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task2).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(q1).getByRole("button", { name: "Send answer" }) as HTMLButtonElement).disabled).toBe(true);
  pending.shift()!();
  expect(await screen.findByText(/Sent task #77 back to builder-1/)).toBeTruthy();
  await waitFor(() =>
    expect((within(task1).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(false),
  );

  // 3. Answering Q1 updates only Q1's Send answer button.
  fireEvent.click(within(q1).getByRole("radio", { name: /Keep both/ }));
  fireEvent.click(within(q2).getByRole("radio", { name: /Drop it/ }));
  fireEvent.click(within(q1).getByRole("button", { name: "Send answer" }));
  const sendingBtn = (await within(q1).findByRole("button", { name: "Sending…" })) as HTMLButtonElement;
  await waitFor(() => expect(pending).toHaveLength(1));
  expect(sendingBtn.disabled).toBe(true);
  expect((within(q1).getByRole("button", { name: "Clear choice" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(q2).getByRole("button", { name: "Send answer" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task1).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(true);
  expect((within(task2).getByRole("button", { name: "Accept" }) as HTMLButtonElement).disabled).toBe(true);
  pending.shift()!();
  expect(await screen.findByText("Answer sent to builder-1.")).toBeTruthy();
});

it("shows an incomplete heading when no row loaded, formats failed sources, and reloads on Try again", async () => {
  queue = [
    200,
    {
      rows: [],
      total: null,
      complete: false,
      sources: {
        approvals: { error: "timeout" },
        questions: { error: "timeout" },
        tasks: { error: "timeout" },
      },
    },
  ];
  show();
  expect(await screen.findByRole("heading", { name: "Waiting for you (incomplete)" })).toBeTruthy();
  const alert = screen.getByRole("alert");
  expect(alert.textContent).toContain(
    "Could not read your approvals, questions and tasks, so this list is not complete.",
  );

  queue = [200, queueOf([bare("task", 42, "Sign the form")])];
  fireEvent.click(within(alert).getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "Waiting for you (1)" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("Sign the form")).toBeTruthy();
});

it("offers Clear choice once a question option is selected and clears it", async () => {
  queue = [200, queueOf([question()])];
  show();
  const send = (await screen.findByRole("button", { name: "Send answer" })) as HTMLButtonElement;
  expect(screen.queryByRole("button", { name: "Clear choice" })).toBeNull();
  expect(send.disabled).toBe(true);

  fireEvent.click(screen.getByRole("radio", { name: /Keep both/ }));
  const clear = screen.getByRole("button", { name: "Clear choice" });
  expect(send.disabled).toBe(false);

  fireEvent.click(clear);
  expect(screen.queryByRole("button", { name: "Clear choice" })).toBeNull();
  expect(screen.getAllByRole("radio").every((r) => !(r as HTMLInputElement).checked)).toBe(true);
  expect(send.disabled).toBe(true);

  // Clearing a choice preserves any free-text answer.
  fireEvent.click(screen.getByRole("radio", { name: /Drop it/ }));
  fireEvent.change(screen.getByRole("textbox"), { target: { value: "Handle in a follow-up" } });
  fireEvent.click(screen.getByRole("button", { name: "Clear choice" }));
  fireEvent.click(send);
  expect(await screen.findByText("Answer sent to builder-1.")).toBeTruthy();
  expect(answers).toEqual([{ question_id: "Q1", text: "Handle in a follow-up" }]);
});

it("sets aria-expanded on Send back, focuses the note on open, and closes and clears on Cancel", async () => {
  queue = [200, queueOf([reviewTask()])];
  show();
  const sendBackBtn = await screen.findByRole("button", { name: "Send back" });
  expect(sendBackBtn.getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByLabelText(/Note for the agent/i)).toBeNull();

  fireEvent.click(sendBackBtn);
  expect(sendBackBtn.getAttribute("aria-expanded")).toBe("true");
  const note = screen.getByLabelText(/Note for the agent/i) as HTMLTextAreaElement;
  expect(document.activeElement).toBe(note);

  fireEvent.change(note, { target: { value: "Please cover the empty case." } });
  expect(note.value).toBe("Please cover the empty case.");

  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(sendBackBtn.getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByLabelText(/Note for the agent/i)).toBeNull();

  fireEvent.click(sendBackBtn);
  expect(sendBackBtn.getAttribute("aria-expanded")).toBe("true");
  const reopenedNote = screen.getByLabelText(/Note for the agent/i) as HTMLTextAreaElement;
  expect(reopenedNote.value).toBe("");
  expect(document.activeElement).toBe(reopenedNote);
});
