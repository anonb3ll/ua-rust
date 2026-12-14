export { UnifiedAgentClient } from "./client.js";
export {
  CapabilityCatalog,
  ControlCenterClient,
  NodeSessionCancelOutcome,
  NodeSessionOutcome,
  NodesPayload,
  PlatformManifest,
  QueueHealth,
  Run,
  RunsPage,
  SessionsListPayload,
} from "./control-center.js";
export type {
  NodeSessionCancelOutcome as NodeSessionCancelOutcomeType,
  NodeSessionOutcome as NodeSessionOutcomeType,
  NodesPayload as NodesPayloadType,
  QueueHealth as QueueHealthType,
  QueueHealthQuery,
  Run as RunType,
  RunListQuery,
  RunsPage as RunsPageType,
  SessionsListPayload as SessionsListPayloadType,
} from "./control-center.js";
export type {
  ApprovalPending,
  ApprovalResolveParams,
  DelegateParams,
  DeliveryReceipt,
  DeliveryReceiptLease,
  DeliveryReceiptTransition,
  EventLogEntry,
  EventLogQueryParams,
  EventLogQueryResult,
  EventLogVerifyResult,
  EvidenceReportParams,
  EvidenceReportResult,
  ExecutorAuthProof,
  McpHealthTelemetry,
  MemorySaveParams,
  MemorySearchHit,
  MemorySearchParams,
  ProfileStatus,
  CapabilityCatalogResult,
  CapabilityCatalogParams,
  SystemDoctorReport,
  TaskAddParams,
  TaskClaimContested,
  TaskClaimParams,
  TaskClaimResult,
  TaskListParams,
  TaskUpdateParams,
  UnifiedAgentClientOptions,
  VaultQueryParams,
  VaultQueryResult,
  VaultReadParams,
  VaultReadResult,
  VaultSearchParams,
  VaultSearchResult,
} from "./client.js";
export type {
  ControlCenterClientOptions,
  CapabilityCatalog as CapabilityCatalogType,
  PlatformManifest as PlatformManifestType,
  PlatformObjectRef,
  ApprovalRequest,
  ApprovalResolveRequest,
  EvidenceCreateRequest,
  TaskCreateRequest,
  TaskUpdateRequest,
  WorkProductSubmitRequest,
} from "./control-center.js";

export {
  HubTransport,
  KNOWN_HANDSHAKE_PROTOCOL_VERSIONS,
  MCP_PROTOCOL_VERSION,
  SseFrameParser,
  decodeRpc,
  decodeSseFrames,
  decodeSseRpc,
  unwrapToolResult,
} from "./hub.js";
export type {
  FetchBodyReader,
  FetchLike,
  HubClientCapabilities,
  HubProgressEvent,
  HubServerCapabilities,
  HubTransportOptions,
  JsonRpcFrame,
} from "./hub.js";
export type { CallToolOptions } from "./hub.js";

export {
  HubApprovalRequiredError,
  HubAuthError,
  HubNegotiationError,
  HubRpcError,
  HubTransportError,
  HubValidationError,
  UnifiedAgentClientError,
} from "./errors.js";

// Re-export protocol shapes so consumers can depend on one package for calls + types.
export {
  Approval,
  MemoryRecord,
  Task,
  ToolInvocation,
  DispatchRequest,
  PolicyDecision,
} from "@unified-agent/protocol";
export type {
  Approval as ApprovalType,
  MemoryRecord as MemoryRecordType,
  Task as TaskType,
  ToolInvocation as ToolInvocationType,
  DispatchRequest as DispatchRequestType,
  PolicyDecision as PolicyDecisionType,
} from "@unified-agent/protocol";
