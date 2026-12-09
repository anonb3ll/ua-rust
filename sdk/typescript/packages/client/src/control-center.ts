/**
 * Typed HTTP client for the Web Control Center API.
 *
 * This is a view adapter, not a second task or policy implementation.
 * The hub remains authoritative for queue classification, authentication,
 * policy, and mutations. This client validates request and response contracts.
 */

import { z } from "zod";

import {
  ApprovalRequest as ApprovalRequestSchema,
  ApprovalRequestResult,
  ApprovalResolveRequest as ApprovalResolveRequestSchema,
  ApprovalResolveResult,
  EvidenceCreateRequest as EvidenceCreateRequestSchema,
  EvidenceCreateOutcome,
  TaskCreateRequest as TaskCreateRequestSchema,
  TaskUpdateRequest as TaskUpdateRequestSchema,
  TaskWriteOutcome,
  WorkProductReleaseRequest as WorkProductReleaseRequestSchema,
  WorkProductSubmitRequest as WorkProductSubmitRequestSchema,
  WorkProductWriteOutcome,
  type ApprovalRequest,
  type ApprovalResolveRequest,
  type EvidenceCreateRequest,
  type TaskCreateRequest,
  type TaskUpdateRequest,
  type WorkProductSubmitRequest,
} from "@unified-agent/protocol";

import {
  HubApprovalRequiredError,
  HubAuthError,
  HubTransportError,
  HubValidationError,
} from "./errors.js";
import type { FetchLike } from "./hub.js";

const PendingApprovalEnvelope = z
  .object({
    approval_id: z.number().int().positive(),
    status: z.literal("pending"),
    tool: z.string().min(1),
    payload: z.record(z.string(), z.unknown()).optional().default({}),
  })
  .passthrough();

const PlatformObjectRef = z.object({
  kind: z.string().min(1),
  id: z.string().min(1),
  uri: z.string().min(1),
});

export type PlatformObjectRef = z.infer<typeof PlatformObjectRef>;

const NodeRow = z
  .object({
    node: z.string().min(1),
    agent: z.string().nullable().optional(),
    device_node: z.string().nullable().optional(),
    version: z.string().nullable().optional(),
    registered_at: z.string().nullable().optional(),
    last_heartbeat: z.string().nullable().optional(),
    os: z.string().nullable().optional(),
    backends: z.array(z.string()),
    harnesses: z.record(z.string(), z.unknown()).optional().default({}),
    worktree_roots: z.array(z.string()).optional().default([]),
  })
  .passthrough();

const NodeDispatchItem = z
  .object({
    id: z.string().min(1),
    node: z.string().min(1),
    agent: z.string().min(1),
    backend: z.string().min(1),
    cwd: z.string(),
    status: z.string().min(1),
    evidence_ref: z.string().min(1),
    prompt_preview: z.string().optional(),
    cancel_requested: z.boolean().optional(),
    outcome_unknown: z.boolean().optional(),
    restartable: z.boolean().optional(),
    task_id: z.number().int().nullable().optional(),
    run_id: z.string().nullable().optional(),
    session_id: z.string().nullable().optional(),
  })
  .passthrough();

export const NodesPayload = z.object({
  nodes: z.array(NodeRow),
  recent_items: z.array(NodeDispatchItem).optional().default([]),
  error: z.string().optional(),
});

export type NodesPayload = z.infer<typeof NodesPayload>;

export const SessionsListPayload = z.object({
  sessions: z.array(z.record(z.string(), z.unknown())),
  open: z.number().int().nonnegative().optional(),
  total: z.number().int().nonnegative().optional(),
  error: z.string().optional(),
});

export type SessionsListPayload = z.infer<typeof SessionsListPayload>;

const QueueHealthMilestone = z
  .object({
    task_id: z.number().int().positive(),
    title: z.string().nullable().optional(),
    judged: z.boolean(),
  })
  .passthrough();

const QueueHealthMilestones = z
  .object({
    review_ready: z.number().int().nonnegative(),
    review_ready_unjudged: z.number().int().nonnegative(),
    unjudged_ids: z.array(z.number().int().positive()),
    milestones: z.array(QueueHealthMilestone),
  })
  .passthrough();

export const QueueHealth = z
  .object({
    as_of: z.string().min(1),
    stale_days: z.number().int().positive(),
    open: z.number().int().nonnegative(),
    active: z.number().int().nonnegative(),
    by_status: z.record(z.string(), z.number().int().nonnegative()),
    parked: z.number().int().nonnegative(),
    parked_folded: z.number().int().nonnegative(),
    stale: z.number().int().nonnegative(),
    stale_actionable: z.number().int().nonnegative(),
    milestones_review_ready_unjudged: z.number().int().nonnegative(),
    milestones: QueueHealthMilestones,
    ready_unowned: z.number().int().nonnegative(),
  })
  .passthrough();

export type QueueHealth = z.infer<typeof QueueHealth>;

const MAX_STALE_DAYS = 36_500;

const QueueHealthQuery = z
  .object({
    stale_days: z.number().int().positive().max(MAX_STALE_DAYS).optional(),
  })
  .strict();

export type QueueHealthQuery = z.infer<typeof QueueHealthQuery>;

const RunLink = z
  .object({
    kind: z.string().min(1),
    id: z.string().min(1),
    uri: z.string().min(1),
  })
  .passthrough();

const RunLinks = z
  .object({
    self: RunLink.nullable(),
    task: RunLink.nullable(),
    delegation: RunLink.nullable().optional(),
    dispatch_run: RunLink.nullable().optional(),
    evidence: z.array(RunLink),
  })
  .passthrough();

/** One uniform run row. Kind-specific fields pass through. */
export const Run = z
  .object({
    run_id: z.string().min(1),
    kind: z.enum(["dispatch", "selfpickup", "session"]),
    task_id: z.number().int().nullable(),
    agent: z.string().nullable(),
    status: z.string().min(1),
    outcome: z.string().nullable(),
    started_at: z.string().nullable(),
    ended_at: z.string().nullable(),
    lease_expires_at: z.string().nullable(),
    abandoned: z.boolean(),
    abandon_reason: z.string().nullable(),
    links: RunLinks,
  })
  .passthrough();

export type Run = z.infer<typeof Run>;

/** `GET /api/runs` page. `next_cursor` is null on the last page. */
export const RunsPage = z.object({
  runs: z.array(Run),
  next_cursor: z.string().nullable(),
  count: z.number().int().nonnegative(),
  truncated: z.boolean(),
  limit: z.number().int().positive(),
});

export type RunsPage = z.infer<typeof RunsPage>;

const RunDetail = z.object({
  run: Run,
});

const RunListQuery = z
  .object({
    kind: z.enum(["dispatch", "selfpickup", "session"]).optional(),
    agent: z.string().min(1).optional(),
    task_id: z.number().int().positive().optional(),
    limit: z.number().int().positive().optional(),
    cursor: z.string().min(1).optional(),
  })
  .strict();

export type RunListQuery = z.infer<typeof RunListQuery>;

const NodeSessionStartRequest = z.object({
  action: z.literal("start").optional(),
  node: z.string().min(1),
  prompt: z.string().min(1),
  cwd: z.string().min(1),
  backend: z.string().min(1),
  model: z.string().nullable().optional(),
  timeout_s: z.number().int().positive().nullable().optional(),
  task_id: z.number().int().positive().nullable().optional(),
  run_id: z.string().nullable().optional(),
});

const NodeSessionCancelRequest = z.object({
  action: z.literal("cancel"),
  item_id: z.string().min(1),
});

export const NodeSessionOutcome = z
  .object({
    item_id: z.string().optional(),
    node: z.string().optional(),
    status: z.string().optional(),
    created_at: z.string().optional(),
    approval_id: z.number().int().optional(),
    tool: z.string().optional(),
    error: z.string().optional(),
  })
  .passthrough();

export type NodeSessionOutcome = z.infer<typeof NodeSessionOutcome>;

export const NodeSessionCancelOutcome = z
  .object({
    item_id: z.string(),
    cancel_requested: z.boolean(),
  })
  .passthrough();

export type NodeSessionCancelOutcome = z.infer<typeof NodeSessionCancelOutcome>;

const PlatformObjectType = z
  .object({
    kind: z.string().min(1),
    uri: z.string().min(1),
    name: z.string().min(1),
    title: z.string().min(1),
    description: z.string(),
    mime_type: z.string().min(1),
    collection: z.boolean(),
    served: z.boolean(),
    table: z.string().min(1),
    id_param: z.string().nullable(),
    id_pattern: z.string().nullable(),
    profile_tool: z.string().min(1),
    lifecycle: z.array(z.string()),
    terminal_states: z.array(z.string()),
    event_kinds: z.array(z.string()),
  })
  .passthrough();

export const PlatformManifest = z
  .object({
    schema_version: z.string().min(1),
    product: z.string().min(1),
    object_types: z.array(PlatformObjectType),
  })
  .passthrough();
export type PlatformManifest = z.infer<typeof PlatformManifest>;

const CatalogEntry = z
  .object({
    id: z.string().min(1),
    name: z.string().optional(),
    description: z.string().optional(),
    consumer: z.string().optional(),
    connection_state: z.string().optional(),
    implementation_state: z.string().optional(),
    entry_point: z
      .object({ kind: z.string(), ref: z.string(), note: z.string().optional() })
      .optional(),
    evidence: z
      .array(z.object({ type: z.string(), ref: z.string(), date: z.string().optional() }))
      .optional(),
  })
  .passthrough();
const CapabilityCatalogPayload = z
  .object({
    schema_version: z.string(),
    families: z.array(CatalogEntry),
    items: z.array(CatalogEntry),
    queue_coverage: z.array(z.unknown()),
    traceable_paths: z.array(z.unknown()),
  })
  .passthrough();
export const CapabilityCatalog = z
  .object({
    available: z.boolean(),
    catalog: CapabilityCatalogPayload.nullable(),
    /** Platform object-model manifest — machine-readable object discovery. */
    manifest: PlatformManifest.nullable().optional(),
    meta: z
      .object({
        as_of: z.string(),
        source_baseline_sha: z.string(),
        origin_main_sha: z.string(),
        live_hub_checked_at: z.string(),
        total_items: z.number().int().nonnegative(),
        pilot_families: z.array(z.string()),
        counts_by_state: z.record(z.string(), z.number().int().nonnegative()),
        counts_by_implementation: z.record(z.string(), z.number().int().nonnegative()),
        source: z.string(),
      })
      .optional(),
    error: z.string().optional(),
    status: z.number().int(),
  })
  .passthrough();
export type CapabilityCatalog = z.infer<typeof CapabilityCatalog>;

function encodePlatformPathSegment(value: string, label: string): string {
  if (
    !value.trim() ||
    value === "." ||
    value === ".." ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new HubValidationError(`platform object ${label} is invalid`);
  }
  return encodeURIComponent(value);
}

const DEFAULT_TIMEOUT_MS = 30_000;

async function cancelResponseBody(
  response: Awaited<ReturnType<FetchLike>>,
): Promise<void> {
  try {
    await response.body?.cancel?.();
  } catch {
    // Best-effort cleanup so keep-alive sockets are not leaked.
  }
}

export type ControlCenterClientOptions = {
  /** Hub origin, for example ``http://127.0.0.1:8765``. */
  baseUrl: string;
  /** The same bearer credential used for authenticated hub requests. */
  bearerToken: string;
  /** Optional override for tests. Defaults to global ``fetch``. */
  fetch?: FetchLike;
  /**
   * Abort a request if the hub hasn't responded within this many
   * milliseconds. Default 30000; set ``<= 0`` or ``Infinity`` to disable.
   */
  timeoutMs?: number;
};

export type {
  ApprovalRequest,
  ApprovalResolveRequest,
  EvidenceCreateRequest,
  TaskCreateRequest,
  TaskUpdateRequest,
  WorkProductSubmitRequest,
};

export class ControlCenterClient {
  readonly baseUrl: string;
  private readonly bearerToken: string;
  private readonly fetchImpl: FetchLike;
  private readonly timeoutMs: number;

  constructor(options: ControlCenterClientOptions) {
    if (!options.baseUrl?.trim()) {
      throw new HubTransportError("control center base URL is required");
    }
    if (!options.bearerToken?.trim()) {
      throw new HubAuthError(0, "control center bearer token is required");
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (typeof timeoutMs !== "number" || Number.isNaN(timeoutMs)) {
      throw new HubValidationError("control center timeoutMs must be a number");
    }
    this.baseUrl = options.baseUrl.replace(/\/$/, "");
    this.bearerToken = options.bearerToken;
    this.fetchImpl = options.fetch ?? (globalThis.fetch as FetchLike);
    this.timeoutMs = timeoutMs;
  }

  /** Fetch the platform object registry; this never grants object access. */
  async platformManifest(): Promise<PlatformManifest> {
    return this.getJson("/api/platform/manifest", PlatformManifest, "platform manifest");
  }

  /** Fetch static, provenance-bearing capability evidence. */
  async capabilityCatalog(): Promise<CapabilityCatalog> {
    return this.getJson("/api/capability-catalog", CapabilityCatalog, "capability catalog");
  }

  /** Read one authenticated platform object using a caller-owned Zod envelope schema. */
  async platformObject<T>(ref: PlatformObjectRef, schema: z.ZodType<T>): Promise<T> {
    const parsed = PlatformObjectRef.safeParse(ref);
    if (!parsed.success) {
      throw new HubValidationError("platform object reference is invalid", {
        cause: parsed.error,
      });
    }
    const path = `/api/platform/objects/${encodePlatformPathSegment(parsed.data.kind, "kind")}/${encodePlatformPathSegment(parsed.data.id, "id")}`;
    return this.getJson(path, schema, "platform object");
  }

  /** Create a task through the authenticated platform API. The hub attributes the actor. */
  async createTask(body: TaskCreateRequest): Promise<z.infer<typeof TaskWriteOutcome>> {
    return this.postJson("/api/tasks", TaskCreateRequestSchema, body, TaskWriteOutcome, "task create");
  }

  /** Update a task through the hub's authorized action route. */
  async updateTask(body: TaskUpdateRequest): Promise<z.infer<typeof TaskWriteOutcome>> {
    return this.postJson("/api/action/task", TaskUpdateRequestSchema, body, TaskWriteOutcome, "task update");
  }

  /** Resolve an approval. The hub requires a verified human identity. */
  async resolveApproval(body: ApprovalResolveRequest): Promise<z.infer<typeof ApprovalResolveResult>> {
    return this.postJson(
      "/api/action/approval",
      ApprovalResolveRequestSchema,
      body,
      ApprovalResolveResult,
      "approval resolution",
      { throwOn202: true },
    );
  }

  /** Append evidence through the canonical, identity-attributed evidence writer. */
  async createEvidence(body: EvidenceCreateRequest): Promise<z.infer<typeof EvidenceCreateOutcome>> {
    return this.postJson("/api/evidence", EvidenceCreateRequestSchema, body, EvidenceCreateOutcome, "evidence append");
  }

  /** Queue an approval request without executing the requested tool. */
  async requestApproval(body: ApprovalRequest): Promise<z.infer<typeof ApprovalRequestResult>> {
    return this.postJson("/api/approvals/request", ApprovalRequestSchema, body, ApprovalRequestResult, "approval request");
  }

  /** Submit a hub-workspace file; the hub owns policy and queues human review. */
  async submitWorkProduct(body: WorkProductSubmitRequest): Promise<z.infer<typeof WorkProductWriteOutcome>> {
    return this.postJson(
      "/api/work-products",
      WorkProductSubmitRequestSchema,
      body,
      WorkProductWriteOutcome,
      "work product submit",
    );
  }

  /** Retry an approved submission using the hub's stored, approval-bound inputs. */
  async releaseWorkProduct(workProductId: number): Promise<z.infer<typeof WorkProductWriteOutcome>> {
    const request = WorkProductReleaseRequestSchema.safeParse({ work_product_id: workProductId });
    if (!request.success) {
      throw new HubValidationError("control center work product release request is invalid", { cause: request.error });
    }
    return this.postJson(
      `/api/work-products/${request.data.work_product_id}/release`,
      z.object({}).strict(),
      {},
      WorkProductWriteOutcome,
      "work product release",
    );
  }

  /** Read queue health (open, parked, stale, and review-ready milestone counts). */
  async queueHealth(query: QueueHealthQuery = {}): Promise<QueueHealth> {
    const parsed = QueueHealthQuery.safeParse(query);
    if (!parsed.success) {
      throw new HubValidationError("control center queue health request is invalid", {
        cause: parsed.error,
      });
    }
    const qs = new URLSearchParams();
    if (parsed.data.stale_days !== undefined) {
      qs.set("stale_days", String(parsed.data.stale_days));
    }
    const suffix = qs.toString() ? `?${qs}` : "";
    return this.getJson(`/api/queue-health${suffix}`, QueueHealth, "queue health");
  }

  /** List registered ua-node devices and recent dispatches (Sessions launcher). */
  async listNodes(): Promise<z.infer<typeof NodesPayload>> {
    return this.getJson("/api/nodes", NodesPayload, "nodes");
  }

  /** List recent agent sessions (optional agent / open filter). */
  async listSessions(filter: { agent?: string; status?: "open" | "all" } = {}): Promise<
    z.infer<typeof SessionsListPayload>
  > {
    const qs = new URLSearchParams();
    if (filter.agent) qs.set("agent", filter.agent);
    if (filter.status === "open") qs.set("status", "open");
    const suffix = qs.toString() ? `?${qs}` : "";
    return this.getJson(`/api/sessions${suffix}`, SessionsListPayload, "sessions");
  }

  /** List uniform run rows. Filters and the cursor are optional. */
  async listRuns(filter: RunListQuery = {}): Promise<RunsPage> {
    const query = RunListQuery.safeParse(filter);
    if (!query.success) {
      throw new HubValidationError("control center runs list request is invalid", {
        cause: query.error,
      });
    }
    const qs = new URLSearchParams();
    if (query.data.kind) qs.set("kind", query.data.kind);
    if (query.data.agent) qs.set("agent", query.data.agent);
    if (query.data.task_id !== undefined) qs.set("task_id", String(query.data.task_id));
    if (query.data.limit !== undefined) qs.set("limit", String(query.data.limit));
    if (query.data.cursor) qs.set("cursor", query.data.cursor);
    const suffix = qs.toString() ? `?${qs}` : "";
    return this.getJson(`/api/runs${suffix}`, RunsPage, "runs");
  }

  /** Read one run row. An unknown id is a transport error with status 404. */
  async getRun(runId: string): Promise<Run> {
    if (!runId.trim()) {
      throw new HubValidationError("run id is invalid");
    }
    const detail = await this.getJson(
      `/api/runs/${encodeURIComponent(runId)}`,
      RunDetail,
      "run",
    );
    return detail.run;
  }

  /** Queue a harness session on a registered node (approval-gated). */
  async startNodeSession(
    body: z.input<typeof NodeSessionStartRequest>,
  ): Promise<z.infer<typeof NodeSessionOutcome>> {
    return this.postJson(
      "/api/action/node-session",
      NodeSessionStartRequest,
      { action: "start", ...body },
      NodeSessionOutcome,
      "node session start",
    );
  }

  /** Request cancel for a queued/claimed node_dispatch item. */
  async cancelNodeSession(itemId: string): Promise<z.infer<typeof NodeSessionCancelOutcome>> {
    return this.postJson(
      "/api/action/node-session",
      NodeSessionCancelRequest,
      { action: "cancel", item_id: itemId },
      NodeSessionCancelOutcome,
      "node session cancel",
      { throwOn202: true },
    );
  }

  /** Re-queue a terminal item using its stored prompt (approval-gated). */
  async restartNodeSession(itemId: string): Promise<z.infer<typeof NodeSessionOutcome>> {
    return this.postJson(
      "/api/action/node-session",
      z.object({ action: z.literal("restart"), item_id: z.string().min(1) }),
      { action: "restart", item_id: itemId },
      NodeSessionOutcome,
      "node session restart",
    );
  }

  private timeoutSignal(): {
    signal: AbortSignal | undefined;
    timedOut: () => boolean;
    cleanup: () => void;
  } {
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0) {
      return { signal: undefined, timedOut: () => false, cleanup: () => {} };
    }
    let didTimeout = false;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      didTimeout = true;
      controller.abort(
        new HubTransportError(`control center request timed out after ${this.timeoutMs}ms`),
      );
    }, this.timeoutMs);
    return {
      signal: controller.signal,
      timedOut: () => didTimeout,
      cleanup: () => clearTimeout(timer),
    };
  }

  private async getJson<T>(path: string, schema: z.ZodType<T>, label: string): Promise<T> {
    const { signal, timedOut, cleanup } = this.timeoutSignal();
    try {
      let response: Awaited<ReturnType<FetchLike>>;
      try {
        response = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method: "GET",
          headers: { Accept: "application/json", Authorization: `Bearer ${this.bearerToken}` },
          ...(signal ? { signal } : {}),
        });
      } catch (cause) {
        if (cause instanceof HubTransportError) {
          throw cause;
        }
        if (timedOut()) {
          throw new HubTransportError(
            `control center request timed out after ${this.timeoutMs}ms`,
            { cause },
          );
        }
        throw new HubTransportError("control center request failed", { cause });
      }
      if (response.status === 401 || response.status === 403) {
        await cancelResponseBody(response);
        throw new HubAuthError(response.status, `control center rejected credentials (HTTP ${response.status})`);
      }
      if (!response.ok) {
        await cancelResponseBody(response);
        throw new HubTransportError(`control center HTTP ${response.status}`, { status: response.status });
      }
      let payload: unknown;
      try {
        payload = JSON.parse(await response.text());
      } catch (cause) {
        if (cause instanceof HubTransportError) {
          throw cause;
        }
        if (timedOut()) {
          throw new HubTransportError(
            `control center request timed out after ${this.timeoutMs}ms`,
            { cause },
          );
        }
        throw new HubTransportError("control center returned invalid JSON", { cause });
      }
      if (response.status === 202) {
        throw this.pendingApprovalError(payload, label);
      }
      const parsed = schema.safeParse(payload);
      if (!parsed.success) throw new HubValidationError(`control center returned invalid ${label}`, { cause: parsed.error });
      return parsed.data;
    } finally {
      cleanup();
    }
  }

  private pendingApprovalError(payload: unknown, label: string): Error {
    const pending = PendingApprovalEnvelope.safeParse(payload);
    if (pending.success) {
      return new HubApprovalRequiredError(
        pending.data.approval_id,
        pending.data.tool,
        pending.data.payload,
      );
    }
    return new HubValidationError(
      `control center returned HTTP 202 with invalid pending approval for ${label}`,
      { cause: pending.error },
    );
  }

  private async postJson<TRequest, TResponse>(
    path: string,
    requestSchema: z.ZodType<TRequest>,
    body: unknown,
    responseSchema: z.ZodType<TResponse>,
    label: string,
    options: { throwOn202?: boolean } = {},
  ): Promise<TResponse> {
    const request = requestSchema.safeParse(body);
    if (!request.success) {
      throw new HubValidationError(`control center ${label} request is invalid`, { cause: request.error });
    }
    const { signal, timedOut, cleanup } = this.timeoutSignal();
    try {
      let response: Awaited<ReturnType<FetchLike>>;
      try {
        response = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method: "POST",
          headers: {
            Accept: "application/json",
            Authorization: `Bearer ${this.bearerToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(request.data),
          ...(signal ? { signal } : {}),
        });
      } catch (cause) {
        if (cause instanceof HubTransportError) {
          throw cause;
        }
        if (timedOut()) {
          throw new HubTransportError(
            `control center request timed out after ${this.timeoutMs}ms`,
            { cause },
          );
        }
        throw new HubTransportError("control center request failed", { cause });
      }
      if (response.status === 401 || response.status === 403) {
        await cancelResponseBody(response);
        throw new HubAuthError(response.status, `control center rejected credentials (HTTP ${response.status})`);
      }
      if (!response.ok) {
        const detail = await response.text().catch(async () => {
          await cancelResponseBody(response);
          return "";
        });
        throw new HubTransportError(
          `control center HTTP ${response.status}${detail ? `: ${detail.slice(0, 200)}` : ""}`,
          { status: response.status },
        );
      }
      let payload: unknown;
      try {
        payload = JSON.parse(await response.text());
      } catch (cause) {
        if (cause instanceof HubTransportError) {
          throw cause;
        }
        if (timedOut()) {
          throw new HubTransportError(
            `control center request timed out after ${this.timeoutMs}ms`,
            { cause },
          );
        }
        throw new HubTransportError("control center returned invalid JSON", { cause });
      }
      if (options.throwOn202 && response.status === 202) {
        throw this.pendingApprovalError(payload, label);
      }
      const parsed = responseSchema.safeParse(payload);
      if (!parsed.success) {
        throw new HubValidationError(`control center returned invalid ${label} response`, { cause: parsed.error });
      }
      return parsed.data;
    } finally {
      cleanup();
    }
  }
}
