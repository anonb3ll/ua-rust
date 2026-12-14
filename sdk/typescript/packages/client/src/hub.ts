/**
 * Streamable-HTTP MCP transport for the Unified Agent hub.
 *
 * Mirrors the original Python hub's executor ``HubClient``: initialize → session id →
 * tools/call, with SSE or JSON result decoding. Policy, approval, and sandbox
 * stay on the hub — this module only speaks JSON-RPC over HTTP.
 *
 * Session lifecycle (see examples/node-worker.mjs for a full
 * long-lived consumer):
 * - **Single-flight**: concurrent callers (``ensureSession()`` directly, or
 *   indirectly via ``callTool``/``listTools``) share one in-flight
 *   ``initialize`` — never open a duplicate session.
 * - **Retry**: expired sessions (HTTP 404) re-handshake once, then retry the
 *   same call. Transient transport failures retry only when the call is
 *   marked retryable (explicit option, or arguments carry
 *   ``idempotency_key``). Mutations without an idempotency key are never
 *   blind-retried. Auth and JSON-RPC tool errors never retry.
 * - **Timeout**: every request is bounded by ``requestTimeoutMs`` (default
 *   30s; 0 disables it) so a hung connection cannot stall a caller forever
 *   even without an explicit ``AbortSignal``. A timeout surfaces as
 *   ``HubTransportError`` with no ``status`` (the same retryability bucket as
 *   a network failure) — distinct from a caller's own cancellation, which
 *   still propagates as the caller's abort reason unwrapped.
 * - **Close**: ``close()`` is best-effort (a failed DELETE never throws) and
 *   always resets local state, so a client can be reused immediately after —
 *   the next call just re-handshakes.
 *
 * Protocol negotiation:
 * - Requests ``MCP_PROTOCOL_VERSION`` on ``initialize`` and records whatever
 *   the hub actually negotiates back — never assumes the request was honored.
 * - Fails closed (``HubNegotiationError``) if the hub returns a protocol
 *   version this SDK does not recognize as a member of
 *   ``KNOWN_HANDSHAKE_PROTOCOL_VERSIONS``.
 * - Captures the hub's advertised ``capabilities`` from the ``initialize``
 *   result (tools/resources/prompts/logging/experimental) and exposes them
 *   typed via ``serverCapabilities``.
 * - Declares this client's own capabilities (``roots``, ``elicitation``) when
 *   configured via ``HubTransportOptions.capabilities`` — see the caveat on
 *   ``HubClientCapabilities.elicitation`` below before relying on it.
 * - Surfaces ``notifications/progress`` frames via ``CallToolOptions.onProgress``
 *   when a call is made with a progress token. When the fetch result has a
 *   readable ``body`` (the global ``fetch`` does), an SSE response is read
 *   incrementally and each progress frame is delivered as soon as it is
 *   complete, before the final response arrives; the call itself still
 *   resolves at end of stream. Injected fetches that only implement
 *   ``text()`` get the same frames after the whole body is read.
 */

import {
  HubAuthError,
  HubNegotiationError,
  HubRpcError,
  HubTransportError,
} from "./errors.js";

/**
 * Every protocol revision reachable via the classic ``initialize`` handshake
 * this transport speaks, oldest to newest. Verified 2026-09-11 against the
 * installed hub's own dependency source
 * (``mcp_types.version.HANDSHAKE_PROTOCOL_VERSIONS`` and
 * ``mcp.server.runner._negotiate_initialize``): the hub echoes back whichever
 * of these the client requests, and substitutes its own newest handshake
 * revision for anything else — it never rejects ``initialize`` outright over
 * version choice. A response outside this set is a genuine contract break,
 * not a normal negotiation outcome, and is treated as such (see
 * ``HubNegotiationError``).
 */
export const KNOWN_HANDSHAKE_PROTOCOL_VERSIONS = [
  "2024-11-05",
  "2025-03-26",
  "2025-06-18",
  "2025-11-25",
] as const;

/**
 * Newest protocol revision reachable via the classic ``initialize`` handshake
 * this transport implements.
 *
 * Deliberately **not** ``2026-07-28``, even though that is the hub's reported
 * ``LATEST_PROTOCOL_VERSION`` / operator-doc "target": ``2026-07-28`` replaces
 * ``initialize`` with a stateless per-request envelope, a different wire
 * transport this SDK does not speak. The hub decides a connection's protocol
 * era from the *shape* of the very first request it receives
 * (``mcp.server.runner.serve_dual_era_loop``): a classic ``initialize``
 * request permanently opens a legacy-era connection that cannot reach
 * ``2026-07-28`` no matter what ``protocolVersion`` string is sent, and on a
 * connection that *did* open at ``2026-07-28`` a later ``initialize`` is
 * rejected outright with ``UNSUPPORTED_PROTOCOL_VERSION``. Reaching
 * ``2026-07-28`` requires a per-request-envelope transport implementation,
 * not a version-string change — see docs/compatibility-matrix.md.
 */
export const MCP_PROTOCOL_VERSION = "2025-11-25";

/**
 * Capabilities this client declares on ``initialize``. Purely a wire
 * declaration to the hub — see the ``elicitation`` note for what it actually
 * buys you today.
 */
export type HubClientCapabilities = {
  /**
   * Declares that this client can answer a server-initiated
   * ``elicitation/create`` request.
   *
   * This transport does not yet *implement* receiving or answering one —
   * doing so needs a channel for server-initiated requests, which a single
   * request/response HTTP exchange per tool call does not provide.
   * Declaring this today is safe but inert: the hub's elicitation path
   * already falls back to parking the request in the ``/ui`` approval queue
   * on any client error or non-response, so a
   * client that declares support but never answers just pays one extra
   * round-trip before landing on the same fallback as declaring nothing.
   */
  elicitation?: boolean;
  /**
   * Declares support for ``roots/list``. Only set this if your application
   * layer actually answers that request — this SDK does not implement it.
   */
  roots?: boolean;
};

/**
 * Server capabilities from the ``initialize`` result, typed per the MCP
 * ``ServerCapabilities`` schema. Every field is optional and the object is
 * not a closed set (a server may advertise additional keys under
 * ``experimental``) — treat absence of a field as "unknown", not "false".
 */
export type HubServerCapabilities = {
  tools?: { listChanged?: boolean };
  resources?: { listChanged?: boolean; subscribe?: boolean };
  prompts?: { listChanged?: boolean };
  logging?: Record<string, unknown>;
  completions?: Record<string, unknown>;
  experimental?: Record<string, Record<string, unknown>>;
};

/**
 * The reader half of a readable response body, structurally compatible with
 * ``ReadableStreamDefaultReader<Uint8Array>``. Only ``read`` is required;
 * ``cancel`` and ``releaseLock`` are called when present.
 */
export type FetchBodyReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array | undefined }>;
  cancel?(reason?: unknown): Promise<unknown> | void;
  releaseLock?(): void;
};

export type FetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal | undefined;
  },
) => Promise<{
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
  /**
   * Optional readable body. When it offers ``getReader()`` (the global
   * ``fetch`` does), a ``text/event-stream`` response is read incrementally
   * and ``notifications/progress`` frames reach ``onProgress`` as they
   * arrive. Without it the transport falls back to ``text()``, so an
   * injected fetch that only implements ``text()`` keeps working.
   */
  body?: {
    cancel?: () => Promise<unknown> | void;
    getReader?: () => FetchBodyReader;
  } | null;
}>;

export type HubTransportOptions = {
  /** Full MCP endpoint, e.g. ``http://127.0.0.1:8765/mcp``. */
  url: string;
  /** Per-agent bearer token. Never logged. */
  bearerToken: string;
  /** Optional override for tests. Defaults to global ``fetch``. */
  fetch?: FetchLike;
  /** Client name reported on initialize. */
  clientName?: string;
  /** Client version reported on initialize. */
  clientVersion?: string;
  /** Capabilities declared on ``initialize``. Defaults to none declared. */
  capabilities?: HubClientCapabilities;
  /**
   * Abort a request if the hub hasn't responded within this many
   * milliseconds. Applies to every request (``initialize`` included), not
   * just ``tools/call``. Default 30000; set 0 to disable and rely solely on
   * a caller-supplied ``AbortSignal``.
   */
  requestTimeoutMs?: number;
};

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;

type JsonRpcRequest = {
  jsonrpc: "2.0";
  id?: number;
  method: string;
  params?: Record<string, unknown>;
};

type JsonRpcResponse = {
  jsonrpc?: string;
  id?: number | string | null;
  result?: unknown;
  error?: { code?: number; message?: string; data?: unknown };
};

/** One ``notifications/progress`` update for an in-flight call. */
export type HubProgressEvent = {
  progress: number;
  total: number | null;
  message: string | null;
};

export type CallToolOptions = {
  /** Abort the request and notify the hub exactly once. */
  signal?: AbortSignal;
  /**
   * Allow bounded transport retries for this call. Defaults to true when
   * ``arguments`` include a non-empty ``idempotency_key``; otherwise false.
   */
  retryable?: boolean;
  /** Total attempts including the first (default 2 when retryable). Cap 3. */
  maxAttempts?: number;
  /**
   * Receive ``notifications/progress`` frames for this call. Providing this
   * attaches a ``_meta.progressToken`` to the request (the request id) so the
   * hub knows to emit progress at all — most calls finish before any
   * progress would be reported and this is a no-op for them. With a
   * streaming body each event fires as its frame arrives; frames naming a
   * different ``progressToken`` are ignored. Aborting the call's ``signal``
   * (even from inside this callback) stops further events and rejects the
   * call; an error thrown here rejects the call with that same error.
   */
  onProgress?: (event: HubProgressEvent) => void;
};

const TRANSIENT_HTTP = new Set([502, 503, 504]);

export class HubTransport {
  readonly url: string;
  private readonly bearerToken: string;
  private readonly fetchImpl: FetchLike;
  private readonly clientName: string;
  private readonly clientVersion: string;
  private readonly clientCapabilities: HubClientCapabilities;
  private readonly requestTimeoutMs: number;
  private sessionId: string | null = null;
  /** Negotiated protocol version from the last successful initialize. */
  private negotiatedProtocolVersion: string | null = null;
  /** Server capabilities from the last successful initialize. */
  private negotiatedServerCapabilities: HubServerCapabilities | null = null;
  private nextId = 1;
  /** Single-flight handshake so concurrent first calls share one initialize. */
  private sessionInit: Promise<string> | null = null;

  constructor(options: HubTransportOptions) {
    if (!options.url?.trim()) {
      throw new HubTransportError("hub url is required");
    }
    if (!options.bearerToken?.trim()) {
      throw new HubAuthError(0, "bearer token is required");
    }
    this.url = options.url.replace(/\/$/, "");
    this.bearerToken = options.bearerToken;
    this.fetchImpl = options.fetch ?? (globalThis.fetch as FetchLike);
    this.clientName = options.clientName ?? "@unified-agent/client";
    this.clientVersion = options.clientVersion ?? "0.2.1";
    this.clientCapabilities = options.capabilities ?? {};
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  }

  /** Current MCP session id, if initialize has completed. */
  get mcpSessionId(): string | null {
    return this.sessionId;
  }

  /** Protocol version returned by the hub on initialize, if known. */
  get protocolVersion(): string | null {
    return this.negotiatedProtocolVersion;
  }

  /** Server capabilities from the hub's initialize result, if known. */
  get serverCapabilities(): HubServerCapabilities | null {
    return this.negotiatedServerCapabilities;
  }

  /** Drop the session so the next call re-handshakes. */
  resetSession(): void {
    this.sessionId = null;
    this.negotiatedProtocolVersion = null;
    this.negotiatedServerCapabilities = null;
    this.sessionInit = null;
  }

  async close(): Promise<void> {
    if (!this.sessionId) {
      return;
    }
    // Bounded even on close: a hung DELETE must not stall a graceful shutdown
    // (see examples/node-worker.mjs) any longer than an ordinary request would.
    const { signal, cleanup } = this.boundedSignal(undefined);
    try {
      await this.fetchImpl(this.url, {
        method: "DELETE",
        headers: this.headers(),
        ...(signal ? { signal } : {}),
      });
    } catch {
      // Best-effort teardown.
    } finally {
      cleanup();
      this.sessionId = null;
      this.negotiatedProtocolVersion = null;
      this.negotiatedServerCapabilities = null;
      this.sessionInit = null;
    }
  }

  async ensureSession(): Promise<string> {
    if (this.sessionInit) {
      return this.sessionInit;
    }
    if (this.sessionId) {
      return this.sessionId;
    }
    this.sessionInit = this.handshake()
      .catch((err) => {
        this.sessionId = null;
        this.negotiatedProtocolVersion = null;
        this.negotiatedServerCapabilities = null;
        throw err;
      })
      .finally(() => {
        this.sessionInit = null;
      });
    return this.sessionInit;
  }

  private wireCapabilities(): Record<string, unknown> {
    const wire: Record<string, unknown> = {};
    if (this.clientCapabilities.elicitation) {
      wire.elicitation = {};
    }
    if (this.clientCapabilities.roots) {
      wire.roots = { listChanged: false };
    }
    return wire;
  }

  private async handshake(): Promise<string> {
    const { body, headers } = await this.post({
      jsonrpc: "2.0",
      id: this.nextId++,
      method: "initialize",
      params: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: this.wireCapabilities(),
        clientInfo: { name: this.clientName, version: this.clientVersion },
      },
    });
    if (body.error) {
      const detail =
        typeof body.error.message === "string"
          ? body.error.message
          : "initialize JSON-RPC error";
      throw new HubRpcError(detail, body.error);
    }
    const result = body.result;
    if (!result || typeof result !== "object" || Array.isArray(result)) {
      throw new HubTransportError("hub initialize returned no result object");
    }
    const resultObj = result as { protocolVersion?: unknown; capabilities?: unknown };
    const protocolVersion = resultObj.protocolVersion;
    if (typeof protocolVersion !== "string" || !protocolVersion.trim()) {
      throw new HubTransportError(
        "hub initialize returned no protocolVersion",
      );
    }
    const negotiated = protocolVersion.trim();
    // Fail closed: a version outside the known handshake set means either a
    // hub running an incompatible dependency version or a genuine wire
    // contract break — either way, downstream capability assumptions in this
    // SDK cannot be trusted, so don't guess.
    if (!(KNOWN_HANDSHAKE_PROTOCOL_VERSIONS as readonly string[]).includes(negotiated)) {
      throw new HubNegotiationError(negotiated);
    }
    const sessionId = headers.get("mcp-session-id");
    if (!sessionId) {
      throw new HubTransportError("hub returned no mcp-session-id on initialize");
    }
    const serverCapabilities = parseServerCapabilities(resultObj.capabilities);
    await this.post(
      {
        jsonrpc: "2.0",
        method: "notifications/initialized",
      },
      undefined,
      undefined,
      { "mcp-session-id": sessionId },
    );
    this.negotiatedProtocolVersion = negotiated;
    this.negotiatedServerCapabilities = serverCapabilities;
    this.sessionId = sessionId;
    return sessionId;
  }

  async listTools(): Promise<unknown> {
    await this.ensureSession();
    const { body } = await this.postWithSessionRecovery({
      jsonrpc: "2.0",
      id: this.nextId++,
      method: "tools/list",
    });
    return this.rpcResult(body);
  }

  async callTool(
    name: string,
    args: Record<string, unknown> = {},
    options: CallToolOptions = {},
  ): Promise<Record<string, unknown>> {
    const maxAttempts = resolveMaxAttempts(args, options);
    let lastError: unknown;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      if (options.signal?.aborted) {
        throw options.signal.reason instanceof Error
          ? options.signal.reason
          : new HubTransportError("request aborted");
      }
      try {
        return await this.callToolOnce(name, args, options);
      } catch (err) {
        lastError = err;
        if (
          attempt >= maxAttempts ||
          options.signal?.aborted ||
          !isRetryableTransportFailure(err)
        ) {
          throw err;
        }
      }
    }
    throw lastError instanceof Error
      ? lastError
      : new HubTransportError("hub request failed");
  }

  private async callToolOnce(
    name: string,
    args: Record<string, unknown>,
    options: CallToolOptions,
  ): Promise<Record<string, unknown>> {
    await this.ensureSession();
    const id = this.nextId++;
    const cancel = this.cancellation(id, options.signal);
    const params: Record<string, unknown> = { name, arguments: args };
    if (options.onProgress) {
      // Attach a progress token so the hub knows to emit
      // notifications/progress at all; the request id doubles as the token.
      params._meta = { progressToken: id };
    }
    try {
      const { body } = await this.postWithSessionRecovery(
        {
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params,
        },
        options.signal,
        options.onProgress,
      );
      const result = this.rpcResult(body);
      return unwrapToolResult(result);
    } finally {
      cancel();
    }
  }

  /** Send the MCP cancellation notification for an in-flight request. */
  async cancel(requestId: number, reason = "client cancelled"): Promise<void> {
    if (!Number.isInteger(requestId) || requestId < 1) {
      throw new HubTransportError("request id must be a positive integer");
    }
    await this.ensureSession();
    await this.post({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId, reason },
    });
  }

  private cancellation(requestId: number, signal?: AbortSignal): () => void {
    if (!signal) return () => {};
    let sent = false;
    const onAbort = () => {
      if (sent) return;
      sent = true;
      void this.cancel(requestId, "client cancelled").catch(() => undefined);
    };
    signal.addEventListener("abort", onAbort, { once: true });
    return () => signal.removeEventListener("abort", onAbort);
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${this.bearerToken}`,
    };
    if (this.sessionId) {
      headers["mcp-session-id"] = this.sessionId;
    }
    if (extra) {
      Object.assign(headers, extra);
    }
    return headers;
  }

  /**
   * Like {@link post}, but on HTTP 404 clear the session, re-handshake once,
   * and retry the same payload (as the original Python hub client does). This is session
   * recovery, not a mutation blind-retry.
   *
   * Deliberately does **not** gate on the current ``this.sessionId`` before
   * attempting recovery: every caller of this method already
   * called ``ensureSession()`` first, so a session existed for *this* call
   * regardless of what another concurrent caller has since done to the
   * shared field. Gating on it let a second concurrent caller observe the
   * session already nulled by the first caller's recovery and give up
   * instead of joining it — ``ensureSession()``'s single-flight promise is
   * what actually prevents a duplicate handshake here, not this check.
   */
  private async postWithSessionRecovery(
    payload: JsonRpcRequest,
    signal?: AbortSignal,
    onProgress?: (event: HubProgressEvent) => void,
  ): Promise<{ body: JsonRpcResponse; headers: { get(name: string): string | null } }> {
    const usedSessionId = this.sessionId;
    try {
      return await this.post(payload, signal, onProgress);
    } catch (err) {
      if (err instanceof HubTransportError && err.status === 404) {
        // Only clear the shared session if nobody has already replaced it with
        // a fresh session while this request was in flight.
        if (usedSessionId !== null && this.sessionId === usedSessionId) {
          this.sessionId = null;
          this.negotiatedProtocolVersion = null;
          this.negotiatedServerCapabilities = null;
        }
        await this.ensureSession();
        return await this.post(payload, signal, onProgress);
      }
      throw err;
    }
  }

  private async post(
    payload: JsonRpcRequest,
    signal?: AbortSignal,
    onProgress?: (event: HubProgressEvent) => void,
    extraHeaders?: Record<string, string>,
  ): Promise<{ body: JsonRpcResponse; headers: { get(name: string): string | null } }> {
    const { signal: effectiveSignal, didTimeout, cleanup } = this.boundedSignal(signal);
    try {
      return await this.postWithSignal(payload, effectiveSignal, didTimeout, onProgress, extraHeaders);
    } finally {
      cleanup();
    }
  }

  /**
   * Combine a caller-supplied ``AbortSignal`` with this transport's request
   * timeout. Returns the caller's own signal unwrapped when the timeout is
   * disabled, so caller-driven cancellation behaves exactly as before this
   * existed (see ``isAbortError`` handling in {@link postWithSignal}).
   */
  private boundedSignal(callerSignal?: AbortSignal): {
    signal: AbortSignal | undefined;
    didTimeout: () => boolean;
    cleanup: () => void;
  } {
    if (this.requestTimeoutMs <= 0) {
      return { signal: callerSignal, didTimeout: () => false, cleanup: () => {} };
    }
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort(
        new HubTransportError(`hub request timed out after ${this.requestTimeoutMs}ms`),
      );
    }, this.requestTimeoutMs);
    const forwardAbort = () => controller.abort(callerSignal?.reason);
    if (callerSignal?.aborted) {
      controller.abort(callerSignal.reason);
    } else {
      callerSignal?.addEventListener("abort", forwardAbort, { once: true });
    }
    return {
      signal: controller.signal,
      didTimeout: () => timedOut,
      cleanup: () => {
        clearTimeout(timer);
        callerSignal?.removeEventListener("abort", forwardAbort);
      },
    };
  }

  private mapTransportError(cause: unknown, didTimeout: () => boolean): never {
    if (didTimeout()) {
      if (cause instanceof HubTransportError) {
        throw cause;
      }
      throw new HubTransportError(`hub request timed out after ${this.requestTimeoutMs}ms`, {
        cause,
      });
    }
    if (cause instanceof HubTransportError) {
      throw cause;
    }
    if (isAbortError(cause)) {
      throw cause;
    }
    throw new HubTransportError("hub request failed", { cause });
  }

  private async postWithSignal(
    payload: JsonRpcRequest,
    signal: AbortSignal | undefined,
    didTimeout: () => boolean,
    onProgress?: (event: HubProgressEvent) => void,
    extraHeaders?: Record<string, string>,
  ): Promise<{ body: JsonRpcResponse; headers: { get(name: string): string | null } }> {
    let response: Awaited<ReturnType<FetchLike>>;
    try {
      response = await this.fetchImpl(this.url, {
        method: "POST",
        headers: this.headers(extraHeaders),
        body: JSON.stringify(payload),
        ...(signal ? { signal } : {}),
      });
    } catch (cause) {
      this.mapTransportError(cause, didTimeout);
    }
    if (response.status === 401 || response.status === 403) {
      throw new HubAuthError(
        response.status,
        `hub rejected credentials (HTTP ${response.status})`,
      );
    }
    if (!response.ok && response.status !== 200) {
      const text = await response.text().catch(() => "");
      throw new HubTransportError(
        `hub HTTP ${response.status}${text ? `: ${text.slice(0, 200)}` : ""}`,
        { status: response.status },
      );
    }
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("text/event-stream")) {
      const progressToken = (payload.params?._meta as { progressToken?: unknown } | undefined)
        ?.progressToken;
      const collector = new SseResponseCollector(progressToken, onProgress, signal);
      let reader: FetchBodyReader | null = null;
      try {
        reader =
          typeof response.body?.getReader === "function" ? response.body.getReader() : null;
      } catch (cause) {
        this.mapTransportError(cause, didTimeout);
      }
      if (reader) {
        await this.readSseStream(reader, collector, signal, didTimeout, response.status);
      } else {
        // Injected fetches without a readable body: buffer, then parse with
        // the same rules. Progress still arrives, only after the whole body.
        let text: string;
        try {
          text = await response.text();
        } catch (cause) {
          this.mapTransportError(cause, didTimeout);
        }
        try {
          collector.push(text);
          collector.end();
        } catch (cause) {
          throw frameError(cause, response.status);
        }
        // An abort from inside onProgress (or one that landed while the body
        // was buffered) fails the call, as on the streaming path.
        if (signal?.aborted) {
          this.mapTransportError(signal.reason ?? abortError(), didTimeout);
        }
      }
      let body: JsonRpcResponse;
      try {
        body = collector.response();
      } catch (cause) {
        throw malformedRpc(cause, response.status);
      }
      return { body, headers: response.headers };
    }
    let text: string;
    try {
      text = await response.text();
    } catch (cause) {
      this.mapTransportError(cause, didTimeout);
    }
    let body: JsonRpcResponse;
    try {
      body = decodeRpc(response.headers, text);
    } catch (cause) {
      throw malformedRpc(cause, response.status);
    }
    return { body, headers: response.headers };
  }

  /**
   * Read an SSE body chunk by chunk, feeding a streaming UTF-8 decoder and the
   * incremental frame parser, so progress frames reach ``onProgress`` as they
   * arrive. Returns at end of stream: the response frame is chosen only once
   * every frame is in (the last frame with ``result``/``error`` wins, as in
   * the buffered path).
   *
   * The request signal bounds the body read, so the request timeout and the
   * caller's cancellation apply even when an injected reader ignores the
   * signal:
   *
   * - The signal is checked before every read, so an abort that has already
   *   happened (a timeout before the body is read, or ``abort()`` called from
   *   inside ``onProgress``) wins over chunks or end of stream that are
   *   already queued in the body.
   * - A pending read is rejected the moment the signal aborts. One abort
   *   listener rejects whichever read is in flight, so a long stream holds
   *   O(1) listeners rather than one per chunk.
   *
   * The reader is cancelled if the read stops before end of stream, and its
   * lock is released in every case. An error thrown by ``onProgress``
   * propagates to the caller unchanged.
   */
  private async readSseStream(
    reader: FetchBodyReader,
    collector: SseResponseCollector,
    signal: AbortSignal | undefined,
    didTimeout: () => boolean,
    status: number,
  ): Promise<void> {
    const decoder = new TextDecoder("utf-8");
    const throwIfAborted = () => {
      if (signal?.aborted) {
        this.mapTransportError(signal.reason ?? abortError(), didTimeout);
      }
    };
    let rejectRead: ((reason: unknown) => void) | undefined;
    const onAbort = () => rejectRead?.(signal?.reason ?? abortError());
    signal?.addEventListener("abort", onAbort, { once: true });
    let reachedEnd = false;
    try {
      for (;;) {
        throwIfAborted();
        let chunk: Awaited<ReturnType<FetchBodyReader["read"]>>;
        try {
          chunk = signal
            ? await new Promise<Awaited<ReturnType<FetchBodyReader["read"]>>>((resolve, reject) => {
                rejectRead = reject;
                reader.read().then(resolve, reject);
              })
            : await reader.read();
        } catch (cause) {
          this.mapTransportError(cause, didTimeout);
        } finally {
          rejectRead = undefined;
        }
        if (chunk.done) {
          reachedEnd = true;
          break;
        }
        if (!chunk.value || chunk.value.byteLength === 0) {
          continue;
        }
        try {
          collector.push(decoder.decode(chunk.value, { stream: true }));
        } catch (cause) {
          throw frameError(cause, status);
        }
      }
      try {
        collector.push(decoder.decode());
        collector.end();
      } catch (cause) {
        throw frameError(cause, status);
      }
      // An abort from inside onProgress for one of the final frames.
      throwIfAborted();
    } finally {
      signal?.removeEventListener("abort", onAbort);
      if (!reachedEnd) {
        // Not awaited: a source whose cancel hangs must not stall the caller.
        try {
          void Promise.resolve(reader.cancel?.(signal?.reason)).catch(() => undefined);
        } catch {
          // Best effort.
        }
      }
      try {
        reader.releaseLock?.();
      } catch {
        // Best effort.
      }
    }
  }

  private rpcResult(message: JsonRpcResponse): unknown {
    if (message.error) {
      const detail =
        typeof message.error.message === "string"
          ? message.error.message
          : "JSON-RPC error";
      throw new HubRpcError(detail, message.error);
    }
    return message.result;
  }
}

export function decodeRpc(
  headers: { get(name: string): string | null },
  text: string,
): JsonRpcResponse {
  const contentType = headers.get("content-type") || "";
  if (contentType.includes("text/event-stream")) {
    return decodeSseRpc(text);
  }
  if (!text.trim()) {
    return {};
  }
  return JSON.parse(text) as JsonRpcResponse;
}

/** A raw SSE frame: a JSON-RPC response (has ``id``) or notification (does not). */
export type JsonRpcFrame = JsonRpcResponse & { method?: string; params?: Record<string, unknown> };

/**
 * Incremental SSE frame parser, shared by the streaming and buffered read
 * paths so both apply the same rules:
 *
 * - Lines end at ``\n``; one trailing ``\r`` is dropped, so CRLF works even
 *   when ``\r`` and ``\n`` arrive in different chunks.
 * - ``data:`` lines accumulate (one optional space after the colon is
 *   removed) and are joined with ``\n`` (SSE spec); a blank line ends the
 *   frame. Comments (``:``) and other fields (``event:``, ``id:``,
 *   ``retry:``) are ignored.
 * - At end of input the last line is processed even without a trailing
 *   newline, and a pending frame is flushed, so a body whose final frame has
 *   no closing blank line still yields that frame.
 * - A frame whose joined data is blank is skipped; any other payload must be
 *   JSON, or ``push``/``end`` throws.
 * - If ``onFrame`` (or ``JSON.parse``) throws, the lines already consumed
 *   stay consumed: the next ``push``/``end`` resumes after the failing frame
 *   instead of emitting earlier frames again.
 *
 * Feeding a body in any chunking yields the same frames as feeding it whole.
 */
export class SseFrameParser {
  private buffer = "";
  /** ``buffer`` holds no newline before this index. */
  private scanned = 0;
  private dataLines: string[] = [];

  constructor(private readonly onFrame: (frame: JsonRpcFrame) => void) {}

  /** Feed decoded text; emits every frame completed by it. */
  push(text: string): void {
    this.buffer += text;
    this.drain();
  }

  /** Signal end of input: process the unterminated last line, flush. */
  end(): void {
    this.drain();
    const rest = this.buffer;
    this.buffer = "";
    this.scanned = 0;
    this.line(rest);
    this.flush();
  }

  /** Process every complete line in the buffer. */
  private drain(): void {
    // Only text after ``scanned`` can hold a newline, so a long line split
    // across many chunks is scanned once and stays linear.
    let searchFrom = this.scanned;
    let start = 0;
    let newline: number;
    try {
      while ((newline = this.buffer.indexOf("\n", searchFrom)) !== -1) {
        let end = newline;
        if (end > start && this.buffer.charCodeAt(end - 1) === 13 /* \r */) {
          end -= 1;
        }
        const line = this.buffer.slice(start, end);
        start = newline + 1;
        searchFrom = start;
        this.line(line);
      }
      searchFrom = this.buffer.length;
    } finally {
      // Runs on a throw too, so consumed lines are never processed twice.
      this.buffer = this.buffer.slice(start);
      this.scanned = searchFrom - start;
    }
  }

  private line(line: string): void {
    if (line.startsWith("data:")) {
      // Preserve intentional leading space after the colon only when present.
      this.dataLines.push(line.slice(5).startsWith(" ") ? line.slice(6) : line.slice(5));
      return;
    }
    if (line === "") {
      this.flush();
    }
  }

  private flush(): void {
    if (this.dataLines.length === 0) {
      return;
    }
    const payload = this.dataLines.join("\n").trim();
    this.dataLines = [];
    if (!payload) {
      return;
    }
    this.onFrame(JSON.parse(payload) as JsonRpcFrame);
  }
}

/**
 * Collects the frames of one SSE response: routes matching
 * ``notifications/progress`` frames to ``onProgress`` the moment each frame
 * completes, and keeps what is needed to pick the JSON-RPC response once the
 * body ends. The response is the last frame carrying ``result``/``error``,
 * falling back to the last frame if none does (the pre-streaming tie-break).
 *
 * A progress frame is delivered when its ``progressToken`` equals this
 * request's token. A frame without a ``progressToken`` is still delivered
 * (it arrived on this request's own response stream); a frame naming a
 * different token is dropped. Once ``signal`` has aborted no further event is
 * delivered, even for frames already in the chunk being parsed.
 *
 * An error thrown by ``onProgress`` is wrapped in a
 * {@link ProgressCallbackError} so the read path can rethrow the caller's own
 * error instead of reporting it as malformed JSON-RPC.
 */
class SseResponseCollector {
  private readonly parser: SseFrameParser;
  private lastFrame: JsonRpcFrame | undefined;
  private lastResponse: JsonRpcFrame | undefined;

  constructor(
    private readonly progressToken: unknown,
    private readonly onProgress?: (event: HubProgressEvent) => void,
    private readonly signal?: AbortSignal,
  ) {
    this.parser = new SseFrameParser((frame) => this.frame(frame));
  }

  push(text: string): void {
    this.parser.push(text);
  }

  end(): void {
    this.parser.end();
  }

  /** The selected response frame. Call after {@link end}. */
  response(): JsonRpcResponse {
    const picked = this.lastResponse ?? this.lastFrame;
    if (!picked) {
      throw new HubTransportError("hub returned an SSE response with no data frame");
    }
    return picked;
  }

  private frame(frame: JsonRpcFrame): void {
    this.lastFrame = frame;
    if (frame.result !== undefined || frame.error !== undefined) {
      this.lastResponse = frame;
    }
    if (
      this.onProgress &&
      frame.id === undefined &&
      frame.method === "notifications/progress"
    ) {
      const params: Record<string, unknown> =
        frame.params && typeof frame.params === "object" ? frame.params : {};
      if ("progressToken" in params && params.progressToken !== this.progressToken) {
        return;
      }
      if (this.signal?.aborted) {
        return;
      }
      try {
        this.onProgress({
          progress: typeof params.progress === "number" ? params.progress : 0,
          total: typeof params.total === "number" ? params.total : null,
          message: typeof params.message === "string" ? params.message : null,
        });
      } catch (error) {
        throw new ProgressCallbackError(error);
      }
    }
  }
}

/** Carries an error thrown by the caller's ``onProgress`` through the parser. */
class ProgressCallbackError {
  constructor(readonly error: unknown) {}
}

/**
 * Parse every SSE frame in a response body, in order. Multi-line ``data:``
 * lines are joined with ``\\n`` (SSE spec). A streamable-HTTP response to one
 * request can carry several frames: zero or more notifications (e.g.
 * ``notifications/progress``) followed by the JSON-RPC response.
 */
export function decodeSseFrames(text: string): JsonRpcFrame[] {
  const frames: JsonRpcFrame[] = [];
  const parser = new SseFrameParser((frame) => frames.push(frame));
  parser.push(text);
  parser.end();
  if (frames.length === 0) {
    throw new HubTransportError("hub returned an SSE response with no data frame");
  }
  return frames;
}

/**
 * Parse one or more SSE frames and return the JSON-RPC response, discarding
 * any notification frames (e.g. progress) without surfacing them. Prefer
 * {@link decodeSseFrames} plus {@link CallToolOptions.onProgress} when
 * notifications matter to the caller.
 */
export function decodeSseRpc(text: string): JsonRpcResponse {
  const collector = new SseResponseCollector(undefined);
  collector.push(text);
  collector.end();
  return collector.response();
}

function malformedRpc(cause: unknown, status: number): HubTransportError {
  return new HubTransportError("hub returned malformed JSON-RPC", { cause, status });
}

/**
 * Map an error raised while parsing SSE frames: the caller's own
 * ``onProgress`` error is returned unchanged, anything else is malformed
 * JSON-RPC.
 */
function frameError(cause: unknown, status: number): unknown {
  return cause instanceof ProgressCallbackError ? cause.error : malformedRpc(cause, status);
}

/** The reason used when an aborted signal carries none. */
function abortError(): Error {
  const err = new Error("request aborted");
  err.name = "AbortError";
  return err;
}

/**
 * Loosely parse the ``capabilities`` object from an ``initialize`` result.
 * The MCP spec explicitly leaves this an open set ("any server can define
 * its own, additional capabilities") — this keeps only the known nested
 * shapes typed and passes ``logging``/``completions``/``experimental``
 * through as opaque objects rather than guessing their internal shape.
 */
function parseServerCapabilities(raw: unknown): HubServerCapabilities {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {};
  }
  const obj = raw as Record<string, unknown>;
  const out: HubServerCapabilities = {};
  for (const key of ["tools", "resources", "prompts"] as const) {
    const value = obj[key];
    if (value && typeof value === "object" && !Array.isArray(value)) {
      out[key] = value as Record<string, unknown>;
    }
  }
  for (const key of ["logging", "completions"] as const) {
    const value = obj[key];
    if (value && typeof value === "object" && !Array.isArray(value)) {
      out[key] = value as Record<string, unknown>;
    }
  }
  if (obj.experimental && typeof obj.experimental === "object" && !Array.isArray(obj.experimental)) {
    out.experimental = obj.experimental as Record<string, Record<string, unknown>>;
  }
  return out;
}

function toolErrorMessage(envelope: Record<string, unknown>): string {
  const content = envelope.content;
  if (Array.isArray(content)) {
    const texts: string[] = [];
    for (const block of content) {
      if (!block || typeof block !== "object") continue;
      const item = block as Record<string, unknown>;
      if (item.type === "text" && typeof item.text === "string" && item.text.trim()) {
        texts.push(item.text);
      }
    }
    if (texts.length > 0) {
      return texts.join("\n");
    }
  }
  return "hub reported a tool error";
}

export function unwrapToolResult(result: unknown): Record<string, unknown> {
  if (!result || typeof result !== "object") {
    return { result };
  }
  const envelope = result as Record<string, unknown>;
  if (envelope.isError) {
    throw new HubRpcError(toolErrorMessage(envelope), envelope);
  }
  const structured = envelope.structuredContent;
  if (structured && typeof structured === "object" && !Array.isArray(structured)) {
    return structured as Record<string, unknown>;
  }
  const content = envelope.content;
  if (Array.isArray(content)) {
    for (const block of content) {
      if (!block || typeof block !== "object") continue;
      const item = block as Record<string, unknown>;
      if (item.type === "text" && typeof item.text === "string") {
        try {
          const parsed: unknown = JSON.parse(item.text);
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            return parsed as Record<string, unknown>;
          }
          return { result: parsed };
        } catch {
          return { text: item.text };
        }
      }
    }
  }
  return envelope;
}

function resolveMaxAttempts(
  args: Record<string, unknown>,
  options: CallToolOptions,
): number {
  const hasIdempotency =
    typeof args.idempotency_key === "string" && args.idempotency_key.trim().length > 0;
  const retryable = options.retryable ?? hasIdempotency;
  if (!retryable) {
    return 1;
  }
  const requested = options.maxAttempts ?? 2;
  return Math.min(3, Math.max(1, Math.floor(requested)));
}

function isRetryableTransportFailure(err: unknown): boolean {
  if (!(err instanceof HubTransportError)) {
    return false;
  }
  if (err.status === undefined) {
    return true; // network / fetch failure
  }
  return TRANSIENT_HTTP.has(err.status);
}

function isAbortError(cause: unknown): boolean {
  return (
    typeof cause === "object" &&
    cause !== null &&
    "name" in cause &&
    (cause as { name?: string }).name === "AbortError"
  );
}
