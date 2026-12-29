/**
 * Activity ledger backfill (`event_log_query`), on-demand hash-chain check
 * (`event_log_verify`), and `fetch()` + `ReadableStream` SSE client for
 * `/api/events/stream` (supporting arbitrary dynamic channel event names).
 */
import { queryOptions } from "@tanstack/react-query";
import { callTool } from "./api";
import { asInt, clipText } from "./coord";
import { asText, redactValue } from "./runs";

/** Backfill page size and visible feed cap. */
export const ACTIVITY_BACKFILL_LIMIT = 500;
export const ACTIVITY_MAX_VISIBLE = 500;
const MAX_PREFIX_CHARS = 120;
const PAYLOAD_CLIP_CHARS = 400;

/** Channel prefix presets for the activity filter datalist. */
export const ACTIVITY_CHANNEL_PRESETS = [
  "agent.task.",
  "agent.approval.",
  "agent.message.",
  "agent.memory.",
  "agent.plan.",
  "agent.delegation.",
  "agent.gateway.",
] as const;

export interface ActivitySearch {
  channel_prefix?: string;
}

export interface ActivityTrust {
  level?: string;
  source?: string;
  author?: string;
  note?: string;
}

export interface ActivityEventRow {
  seq: number;
  org_id: string;
  channel: string;
  originator: string;
  created_at: string;
  payload: string;
  untrusted: boolean;
  trust_note: string;
}

export interface ActivityBackfillData {
  /** Rows in newest-first order for display. */
  events: ActivityEventRow[];
  /** Highest sequence number from the backfill page, if any. */
  seqCursor: number | null;
}

export interface ActivityGapInfo {
  after_seq: number;
  until_seq: number | null;
  reason: string;
}

export interface EventLogVerifyResult {
  ok: boolean;
  checked: number;
  first_bad_seq: string;
  reason: string;
}

export type ActivityStreamState =
  | "connecting"
  | "live"
  | "reconnecting"
  | "approval-required"
  | "offline"
  | "signed-out";

interface RawEventRow {
  seq?: unknown;
  org_id?: unknown;
  channel?: unknown;
  originator?: unknown;
  created_at?: unknown;
  payload?: unknown;
  trust?: unknown;
}

interface EventLogQueryApiResponse {
  events?: RawEventRow[];
  seq_cursor?: unknown;
}

interface EventLogVerifyApiResponse {
  ok?: unknown;
  checked?: unknown;
  first_bad_seq?: unknown;
  reason?: unknown;
}

function stripControlChars(s: string): string {
  let out = "";
  for (const ch of s) {
    const code = ch.charCodeAt(0);
    if (code >= 0x20 && code !== 0x7f) out += ch;
  }
  return out;
}

export function cleanChannelPrefix(raw: unknown): string | undefined {
  if (typeof raw !== "string" && typeof raw !== "number") return undefined;
  const cleaned = Array.from(stripControlChars(String(raw)).trim())
    .slice(0, MAX_PREFIX_CHARS)
    .join("");
  return cleaned.length > 0 ? cleaned : undefined;
}

export function parseActivitySearch(raw: Record<string, unknown>): ActivitySearch {
  const prefix = cleanChannelPrefix(raw.channel_prefix);
  return prefix ? { channel_prefix: prefix } : {};
}

export function validateActivitySearch(raw: Record<string, unknown>): ActivitySearch {
  const parsed = parseActivitySearch(raw);
  return { channel_prefix: parsed.channel_prefix };
}

export function formatEventPayload(payload: unknown): string {
  const redacted = redactValue(payload ?? null);
  let serialized = "";
  try {
    serialized = JSON.stringify(redacted) ?? "";
  } catch {
    serialized = "";
  }
  return clipText(serialized, PAYLOAD_CLIP_CHARS);
}

export function toActivityEventRow(raw: RawEventRow, fallbackChannel = ""): ActivityEventRow | null {
  const seq = typeof raw.seq === "number" && Number.isFinite(raw.seq) ? Math.trunc(raw.seq) : null;
  if (seq === null) return null;
  const channel = asText(raw.channel) || fallbackChannel;
  const trustObj =
    raw.trust !== null && typeof raw.trust === "object" ? (raw.trust as ActivityTrust) : null;
  const trustLevel = trustObj ? asText(trustObj.level) : "";
  const untrusted = trustLevel === "untrusted" || channel.startsWith("sdk.");
  const trustNote = trustObj ? asText(trustObj.note) : "";
  return {
    seq,
    org_id: asText(raw.org_id),
    channel,
    originator: asText(raw.originator),
    created_at: asText(raw.created_at),
    payload: formatEventPayload(raw.payload),
    untrusted,
    trust_note: trustNote,
  };
}

/**
 * Prefix an event's originator with its organization id when the event comes
 * from an organization other than the viewer's own, matching classic activity
 * formatting (`org/name` or bare `org` when originator is empty).
 */
export function formatActivityOriginator(
  viewerOrg: string,
  eventOrg: string,
  originator: string,
): string {
  if (eventOrg && eventOrg !== viewerOrg) {
    return originator ? `${eventOrg}/${originator}` : eventOrg;
  }
  return originator;
}

export function formatGapRange(gap: ActivityGapInfo): string {
  if (gap.until_seq !== null && Number.isFinite(gap.until_seq)) {
    return `#${gap.after_seq + 1} to #${gap.until_seq - 1}`;
  }
  return `after #${gap.after_seq}`;
}

export const activityKeys = {
  all: ["activity"] as const,
  backfill: (prefix?: string) => ["activity", "backfill", prefix ?? ""] as const,
};

/**
 * Initial backfill via `event_log_query` WITHOUT `after_seq`: returns the
 * newest page oldest-first + `seq_cursor`. We reverse rows newest-first.
 */
export function activityBackfillQuery(prefix?: string) {
  return queryOptions({
    queryKey: activityKeys.backfill(prefix),
    queryFn: async ({ signal }): Promise<ActivityBackfillData> => {
      const args: Record<string, unknown> = { limit: ACTIVITY_BACKFILL_LIMIT };
      if (prefix) args.channel_prefix = prefix;
      const resp = await callTool<EventLogQueryApiResponse>("event_log_query", args, signal);
      const rawEvents = Array.isArray(resp.events) ? resp.events : [];
      const parsed: ActivityEventRow[] = [];
      let maxSeq: number | null = null;
      for (const item of rawEvents) {
        const row = toActivityEventRow(item);
        if (row) {
          parsed.push(row);
          if (maxSeq === null || row.seq > maxSeq) maxSeq = row.seq;
        }
      }
      const seqCursor =
        typeof resp.seq_cursor === "number" && Number.isFinite(resp.seq_cursor)
          ? Math.trunc(resp.seq_cursor)
          : maxSeq;
      // Display newest-first, bounded to ACTIVITY_MAX_VISIBLE.
      parsed.reverse();
      return {
        events: parsed.slice(0, ACTIVITY_MAX_VISIBLE),
        seqCursor,
      };
    },
  });
}

/**
 * Recompute the ledger hash chain. Must ONLY run on an explicit button click,
 * never on page load or filter change.
 */
export async function verifyEventLogHashChain(): Promise<EventLogVerifyResult> {
  const resp = await callTool<EventLogVerifyApiResponse>("event_log_verify", {});
  return {
    ok: resp.ok === true,
    checked: asInt(resp.checked),
    first_bad_seq: asText(resp.first_bad_seq),
    reason: asText(resp.reason),
  };
}

export interface SseFrame {
  event: string;
  data: string;
  id?: string;
}

/**
 * Incremental Server-Sent Events parser for `fetch()` + `ReadableStream`.
 * Supports arbitrary dynamic `event:` names, multi-line `data:`, `id:`,
 * comments (`:`), and `\r\n` / `\n` / `\r` line endings across chunk boundaries.
 */
export class SseParser {
  private buffer = "";
  private eventName = "";
  private dataLines: string[] = [];
  private currentId: string | undefined;
  private hasId = false;

  feed(chunk: string): SseFrame[] {
    const frames: SseFrame[] = [];
    this.buffer += chunk;

    let pos = 0;
    while (pos < this.buffer.length) {
      const nlIdx = this.buffer.indexOf("\n", pos);
      const crIdx = this.buffer.indexOf("\r", pos);
      let end = -1;
      let skip = 1;

      if (crIdx !== -1 && (nlIdx === -1 || crIdx < nlIdx)) {
        // Wait if `\r` is the last char in the chunk, as `\n` may arrive next.
        if (crIdx === this.buffer.length - 1) break;
        end = crIdx;
        skip = this.buffer[crIdx + 1] === "\n" ? 2 : 1;
      } else if (nlIdx !== -1) {
        end = nlIdx;
        skip = 1;
      } else {
        break;
      }

      const line = this.buffer.slice(pos, end);
      pos = end + skip;
      const frame = this.processLine(line);
      if (frame) frames.push(frame);
    }

    if (pos > 0) {
      this.buffer = this.buffer.slice(pos);
    }
    return frames;
  }

  private processLine(line: string): SseFrame | null {
    if (line === "") {
      if (this.dataLines.length === 0 && !this.eventName) {
        this.hasId = false;
        this.currentId = undefined;
        return null;
      }
      const frame: SseFrame = {
        event: this.eventName || "message",
        data: this.dataLines.join("\n"),
        ...(this.hasId ? { id: this.currentId } : {}),
      };
      this.eventName = "";
      this.dataLines = [];
      this.hasId = false;
      this.currentId = undefined;
      return frame;
    }

    if (line.startsWith(":")) {
      return null;
    }

    const colon = line.indexOf(":");
    let field: string;
    let value: string;
    if (colon === -1) {
      field = line;
      value = "";
    } else {
      field = line.slice(0, colon);
      value = line.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
    }

    if (field === "event") {
      this.eventName = value;
    } else if (field === "data") {
      this.dataLines.push(value);
    } else if (field === "id") {
      if (!value.includes("\0")) {
        this.currentId = value;
        this.hasId = true;
      }
    }
    return null;
  }
}

export function buildActivityStreamUrl(
  channelPrefix: string | undefined,
  afterSeq: number | null | undefined,
): string {
  const params = new URLSearchParams();
  if (afterSeq !== null && afterSeq !== undefined && Number.isFinite(afterSeq)) {
    params.set("after_seq", String(Math.trunc(afterSeq)));
  }
  if (channelPrefix) {
    params.set("channel_prefix", channelPrefix);
  }
  const qs = params.toString();
  return qs ? `/api/events/stream?${qs}` : "/api/events/stream";
}

export interface ConnectActivityStreamOptions {
  channelPrefix?: string;
  initialAfterSeq?: number | null;
  onEvent: (row: ActivityEventRow) => void;
  onGap: (gap: ActivityGapInfo) => void;
  onState: (state: ActivityStreamState) => void;
  onUnauthorized: () => void;
  onApprovalPending?: (approvalId: number | null, message: string) => void;
  onError?: (status: number, message: string) => void;
  maxReconnects?: number;
  baseDelayMs?: number;
  stableResetMs?: number;
}

const DEFAULT_MAX_RECONNECTS = 5;
const DEFAULT_BASE_DELAY_MS = 1000;
const MAX_BACKOFF_MS = 16_000;
const DEFAULT_STABLE_RESET_MS = 30_000;

function isEventStreamContentType(contentType: string | null): boolean {
  if (!contentType) return false;
  const mediaType = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  return mediaType === "text/event-stream";
}

/**
 * Connect to `/api/events/stream` using `fetch()` + `ReadableStream`.
 * - Dispatches every dynamic channel event name (including `sdk.*`).
 * - Sends `after_seq=0` when backfill succeeded with a null cursor so no events
 *   are skipped on initial connect or reconnect before the first row arrives.
 * - Tracks `id:` and sends `Last-Event-ID` on bounded reconnects, resetting the
 *   reconnect counter once a connection stays open for `stableResetMs`.
 * - Reports `gap` events via `onGap`.
 * - On HTTP `202`, stops permanently and reports the pending approval link.
 * - Only reports `live` for a `text/event-stream` response.
 * - On HTTP `401` OR `event: auth_revoked`, immediately calls `onUnauthorized()`
 *   and stops permanently (never reconnects).
 */
export function connectActivityStream(options: ConnectActivityStreamOptions): () => void {
  const maxReconnects = options.maxReconnects ?? DEFAULT_MAX_RECONNECTS;
  const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
  const stableResetMs = options.stableResetMs ?? DEFAULT_STABLE_RESET_MS;

  let stopped = false;
  let attempts = 0;
  let lastEventId: string | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stableTimer: ReturnType<typeof setTimeout> | undefined;
  let activeController: AbortController | null = null;

  const clearStableTimer = () => {
    if (stableTimer !== undefined) {
      clearTimeout(stableTimer);
      stableTimer = undefined;
    }
  };

  const stopPermanently = () => {
    stopped = true;
    clearStableTimer();
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  };

  const scheduleReconnect = () => {
    clearStableTimer();
    if (stopped) return;
    if (attempts >= maxReconnects) {
      stopped = true;
      options.onState("offline");
      return;
    }
    const delay = Math.min(baseDelayMs * 2 ** attempts, MAX_BACKOFF_MS);
    attempts += 1;
    options.onState("reconnecting");
    timer = setTimeout(() => {
      timer = undefined;
      void openOnce();
    }, delay);
  };

  const handleFrame = (frame: SseFrame): boolean => {
    if (frame.id !== undefined && frame.id !== "") {
      lastEventId = frame.id;
    }

    if (frame.event === "auth_revoked") {
      stopPermanently();
      options.onUnauthorized();
      options.onState("signed-out");
      return false;
    }

    if (frame.event === "gap") {
      try {
        const parsed = JSON.parse(frame.data) as Record<string, unknown>;
        const afterSeq = asInt(parsed.after_seq);
        const untilSeq =
          typeof parsed.until_seq === "number" && Number.isFinite(parsed.until_seq)
            ? Math.trunc(parsed.until_seq)
            : null;
        const reason = asText(parsed.reason) || "gap";
        options.onGap({ after_seq: afterSeq, until_seq: untilSeq, reason });
      } catch {
        options.onGap({ after_seq: 0, until_seq: null, reason: "gap" });
      }
      return true;
    }

    if (frame.data.trim() === "") return true;
    try {
      const parsed = JSON.parse(frame.data) as RawEventRow;
      const row = toActivityEventRow(parsed, frame.event !== "message" ? frame.event : "");
      if (row) {
        attempts = 0;
        if (!lastEventId || row.seq > Number(lastEventId)) {
          lastEventId = String(row.seq);
        }
        options.onEvent(row);
      }
    } catch {
      // Ignore malformed non-JSON frames rather than crashing the stream.
    }
    return true;
  };

  const openOnce = async (): Promise<void> => {
    if (stopped) return;
    const controller = new AbortController();
    activeController = controller;

    const resumeSeq =
      lastEventId !== null && /^\d+$/.test(lastEventId)
        ? Number(lastEventId)
        : (options.initialAfterSeq ?? 0);
    const url = buildActivityStreamUrl(options.channelPrefix, resumeSeq);
    const headers: Record<string, string> = { accept: "text/event-stream" };
    if (lastEventId !== null) {
      headers["last-event-id"] = lastEventId;
    }

    try {
      const resp = await fetch(url, { headers, signal: controller.signal });
      if (stopped) return;

      if (resp.status === 401) {
        stopPermanently();
        options.onUnauthorized();
        options.onState("signed-out");
        return;
      }

      if (resp.status === 202) {
        let approvalId: number | null = null;
        let message = "Live stream requires human approval.";
        try {
          const body = (await resp.json()) as Record<string, unknown>;
          if (typeof body.approval_id === "number" && Number.isFinite(body.approval_id)) {
            approvalId = Math.trunc(body.approval_id);
          }
          if (typeof body.message === "string" && body.message) message = body.message;
          else if (typeof body.error === "string" && body.error) message = body.error;
        } catch {
          // Keep default pending approval copy.
        }
        stopPermanently();
        options.onApprovalPending?.(approvalId, message);
        options.onState("approval-required");
        return;
      }

      if (resp.status >= 400 && resp.status < 500) {
        let message = `The hub answered ${resp.status}.`;
        try {
          const body = (await resp.json()) as Record<string, unknown>;
          if (typeof body.message === "string" && body.message) message = body.message;
          else if (typeof body.error === "string" && body.error) message = body.error;
        } catch {
          // Use status fallback.
        }
        stopPermanently();
        options.onError?.(resp.status, message);
        options.onState("offline");
        return;
      }

      if (!resp.ok || !isEventStreamContentType(resp.headers.get("content-type")) || !resp.body) {
        scheduleReconnect();
        return;
      }

      options.onState("live");
      clearStableTimer();
      stableTimer = setTimeout(() => {
        attempts = 0;
        stableTimer = undefined;
      }, stableResetMs);

      const reader = resp.body.getReader();
      const decoder = new TextDecoder("utf-8");
      const parser = new SseParser();

      try {
        while (!stopped) {
          const { done, value } = await reader.read();
          if (stopped) {
            void reader.cancel();
            return;
          }
          if (done) {
            const tail = decoder.decode();
            if (tail) {
              for (const frame of parser.feed(tail)) {
                if (!handleFrame(frame)) {
                  void reader.cancel();
                  return;
                }
              }
            }
            break;
          }
          const text = decoder.decode(value, { stream: true });
          for (const frame of parser.feed(text)) {
            if (!handleFrame(frame)) {
              void reader.cancel();
              return;
            }
          }
        }
      } finally {
        reader.releaseLock();
      }

      if (!stopped) {
        scheduleReconnect();
      }
    } catch (err) {
      if (stopped || controller.signal.aborted) return;
      if (err instanceof Error && err.name === "AbortError") return;
      scheduleReconnect();
    }
  };

  options.onState("connecting");
  void openOnce();

  return stopPermanently;
}
