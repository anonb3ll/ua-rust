/**
 * Knowledge-graph (`kg_*`) parameter types and Zod response schemas for
 * `@unified-agent/client` (`docs/knowledge-graph.md`, K10).
 *
 * Every schema uses `.passthrough()` on objects so future additive hub fields
 * remain backwards-compatible while core fields stay strictly validated.
 */

import { z } from "zod";

// ---------------------------------------------------------------------------
// Shared KG view schemas
// ---------------------------------------------------------------------------

export const KgClassViewSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().min(1),
    parent: z.string(),
    description: z.string(),
    source: z.string().min(1),
    state: z.string().min(1),
    revision: z.number().int(),
  })
  .passthrough();
export type KgClassView = z.infer<typeof KgClassViewSchema>;

export const KgPredicateViewSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().min(1),
    inverse_name: z.string().nullable(),
    domain: z.string().min(1),
    range_class: z.string().nullable(),
    range_datatype: z.string().nullable(),
    cardinality: z.string().min(1),
    temporal: z.boolean(),
    symmetric: z.boolean(),
    lifecycle: z.string().min(1),
    auto_accept: z.boolean(),
    description: z.string(),
    source: z.string().min(1),
    state: z.string().min(1),
    revision: z.number().int(),
  })
  .passthrough();
export type KgPredicateView = z.infer<typeof KgPredicateViewSchema>;

export const KgNameViewSchema = z
  .object({
    id: z.string().min(1),
    name: z.string(),
    kind: z.string().min(1),
    lang: z.string().nullable().optional(),
  })
  .passthrough();
export type KgNameView = z.infer<typeof KgNameViewSchema>;

export const KgEntityViewSchema = z
  .object({
    id: z.string().min(1),
    external_id: z.string().min(1),
    class: z.string().min(1),
    label: z.string().nullable(),
    aliases: z.array(KgNameViewSchema).default([]),
    keys: z.array(KgNameViewSchema).default([]),
    visibility: z.string().min(1),
    team_id: z.string().nullable().optional(),
    asserted_by: z.string(),
    asserted_by_kind: z.string(),
    created_at: z.string(),
    merged_into: z.string().nullable().optional(),
  })
  .passthrough();
export type KgEntityView = z.infer<typeof KgEntityViewSchema>;

export const KgSourceViewSchema = z
  .object({
    id: z.string().min(1),
    episode_id: z.string().min(1),
    span: z.unknown(),
    extractor: z.string(),
    extractor_version: z.string(),
    confidence: z.number(),
    closed_at: z.string().nullable().optional(),
  })
  .passthrough();
export type KgSourceView = z.infer<typeof KgSourceViewSchema>;

export const KgFactViewSchema = z
  .object({
    id: z.string().min(1),
    kind: z.string().min(1),
    subject_id: z.string().min(1),
    object_id: z.string().nullable().optional(),
    value: z.unknown().optional(),
    predicate: z.string().min(1),
    predicate_id: z.string().min(1),
    state: z.string().min(1),
    world_from: z.string().nullable(),
    world_to: z.string().nullable(),
    valid_from: z.string(),
    valid_to: z.string().nullable(),
    confidence: z.number(),
    asserted_by: z.string(),
    asserted_by_kind: z.string(),
    sources: z.array(KgSourceViewSchema).default([]),
  })
  .passthrough();
export type KgFactView = z.infer<typeof KgFactViewSchema>;

export const KgEvidenceItemSchema = z
  .object({
    episode_id: z.string().min(1),
    episode: z.string(),
    extractor: z.string(),
    extractor_version: z.string(),
    confidence: z.number(),
    span: z.unknown(),
  })
  .passthrough();
export type KgEvidenceItem = z.infer<typeof KgEvidenceItemSchema>;

export const KgPathHopSchema = z
  .object({
    fact_id: z.string().min(1),
    direction: z.string().min(1),
    subject_id: z.string().min(1),
    subject_external_id: z.string().min(1),
    subject_label: z.string(),
    predicate: z.string().min(1),
    object_id: z.string().min(1),
    object_external_id: z.string().min(1),
    object_label: z.string(),
    state: z.string().min(1),
    world_from: z.string().nullable(),
    world_to: z.string().nullable(),
    valid_from: z.string(),
    confidence: z.number(),
    evidence_count: z.number().int().nonnegative(),
    evidence: z.array(KgEvidenceItemSchema).default([]),
  })
  .passthrough();
export type KgPathHop = z.infer<typeof KgPathHopSchema>;

// ---------------------------------------------------------------------------
// Tool result schemas
// ---------------------------------------------------------------------------

export const KgOntologyListingSchema = z
  .object({
    classes: z.array(KgClassViewSchema).default([]),
    predicates: z.array(KgPredicateViewSchema).default([]),
  })
  .passthrough();
export type KgOntologyListing = z.infer<typeof KgOntologyListingSchema>;

export const KgOntologyDefinitionResultSchema = z
  .object({
    class: KgClassViewSchema.optional(),
    predicate: KgPredicateViewSchema.optional(),
  })
  .passthrough();
export type KgOntologyDefinitionResult = z.infer<typeof KgOntologyDefinitionResultSchema>;

export const KgEntityGetResultSchema = z
  .object({
    entity: KgEntityViewSchema,
    class_ancestry: z.array(z.string()).default([]),
    resolved_from: z.string().optional(),
  })
  .passthrough();
export type KgEntityGetResult = z.infer<typeof KgEntityGetResultSchema>;

export const KgEntityResolutionSchema = z
  .object({
    entity: KgEntityViewSchema,
    tier: z.string().min(1),
    created: z.boolean(),
    names_added: z.number().int().nonnegative(),
    candidates: z.array(z.string()).optional(),
  })
  .passthrough();
export type KgEntityResolution = z.infer<typeof KgEntityResolutionSchema>;

export const KgEntityMergeResultSchema = z
  .object({
    merge_id: z.string().min(1),
    survivor_id: z.string().min(1),
    merged_id: z.string().min(1),
    names_moved: z.number().int().nonnegative(),
    facts_moved: z.number().int().nonnegative(),
    literals_moved: z.number().int().nonnegative(),
    facts_closed: z.number().int().nonnegative(),
    collapsed: z.number().int().nonnegative(),
  })
  .passthrough();
export type KgEntityMergeResult = z.infer<typeof KgEntityMergeResultSchema>;

export const KgEntityUnmergeResultSchema = z
  .object({
    merge_id: z.string().min(1),
    entity_id: z.string().min(1),
    survivor_id: z.string().min(1),
    names_restored: z.number().int().nonnegative(),
    facts_restored: z.number().int().nonnegative(),
    literals_restored: z.number().int().nonnegative(),
    facts_kept_closed: z.number().int().nonnegative(),
    redirects_restored: z.number().int().nonnegative(),
  })
  .passthrough();
export type KgEntityUnmergeResult = z.infer<typeof KgEntityUnmergeResultSchema>;

export const KgFactAssertResultSchema = z
  .object({
    fact: KgFactViewSchema,
    invalidated: z.array(z.string()).optional(),
    contradiction: z.string().nullable().optional(),
    contradiction_edge_id: z.string().nullable().optional(),
  })
  .passthrough();
export type KgFactAssertResult = z.infer<typeof KgFactAssertResultSchema>;

export const KgFactReviewResultSchema = z
  .object({
    decision: z.string().min(1),
    fact: KgFactViewSchema,
    accepted_from: z.string().nullable().optional(),
  })
  .passthrough();
export type KgFactReviewResult = z.infer<typeof KgFactReviewResultSchema>;

export const KgFactsResultSchema = z
  .object({
    facts: z.array(KgFactViewSchema).default([]),
  })
  .passthrough();
export type KgFactsResult = z.infer<typeof KgFactsResultSchema>;

export const KgEpisodeIngestReportSchema = z
  .object({
    source_kind: z.string().min(1),
    source_id: z.string().min(1),
    episode_id: z.string().min(1),
    content_hash: z.string().min(1),
    skipped_unchanged: z.boolean(),
    entities_resolved: z.number().int().nonnegative(),
    entities_created: z.number().int().nonnegative(),
    facts_asserted: z.number().int().nonnegative(),
    facts_attached: z.number().int().nonnegative(),
    facts_skipped: z.number().int().nonnegative(),
    sources_closed: z.number().int().nonnegative(),
    forced: z.boolean(),
    failsafe_overridden: z.boolean(),
    truncated: z.record(z.string(), z.unknown()),
  })
  .passthrough();
export type KgEpisodeIngestReport = z.infer<typeof KgEpisodeIngestReportSchema>;

export const KgIngestResultSchema = z
  .object({
    episodes_processed: z.number().int().nonnegative(),
    episodes_skipped_unchanged: z.number().int().nonnegative(),
    entities_resolved: z.number().int().nonnegative(),
    entities_created: z.number().int().nonnegative(),
    facts_asserted: z.number().int().nonnegative(),
    facts_attached: z.number().int().nonnegative(),
    facts_skipped: z.number().int().nonnegative(),
    sources_closed: z.number().int().nonnegative(),
    vault_sync_ran: z.boolean(),
    results: z.array(KgEpisodeIngestReportSchema).default([]),
  })
  .passthrough();
export type KgIngestResult = z.infer<typeof KgIngestResultSchema>;

export const KgHitFactSummarySchema = z
  .object({
    id: z.string().min(1),
    kind: z.string().min(1),
    direction: z.string().min(1),
    predicate: z.string().min(1),
    counterparty_id: z.string().nullable(),
    counterparty_label: z.string().nullable(),
    value: z.unknown().optional(),
    world_from: z.string().nullable(),
    world_to: z.string().nullable(),
    confidence: z.number(),
    evidence_count: z.number().int().nonnegative(),
    sentence: z.string(),
  })
  .passthrough();
export type KgHitFactSummary = z.infer<typeof KgHitFactSummarySchema>;

export const KgSearchExplainSchema = z
  .object({
    seed_entity_id: z.string().min(1),
    seed_label: z.string(),
    hops: z.number().int().nonnegative(),
    path: z.array(KgPathHopSchema).default([]),
    fenced_evidence: z.string(),
    fence_marker: z.string(),
  })
  .passthrough();
export type KgSearchExplain = z.infer<typeof KgSearchExplainSchema>;

export const KgSearchHitSchema = z
  .object({
    entity: KgEntityViewSchema,
    score: z.number(),
    legs: z.array(z.string()).default([]),
    facts: z.array(KgHitFactSummarySchema).optional(),
    explain: KgSearchExplainSchema.nullable().optional(),
  })
  .passthrough();
export type KgSearchHit = z.infer<typeof KgSearchHitSchema>;

export const KgSearchLegsReportSchema = z
  .object({
    lexical_entities: z.number().int().nonnegative(),
    lexical_facts: z.number().int().nonnegative(),
    semantic_candidates: z.number().int().nonnegative(),
    graph_candidates: z.number().int().nonnegative(),
    community_leg: z.string(),
  })
  .passthrough();
export type KgSearchLegsReport = z.infer<typeof KgSearchLegsReportSchema>;

export const KgCommunitySummaryViewSchema = z
  .object({
    community_id: z.string().min(1),
    external_id: z.string().min(1),
    member_count: z.number().int().nonnegative(),
    fact_count: z.number().int().nonnegative(),
    generated: z.boolean(),
    summary: z.string(),
    fenced_summary: z.string(),
    fence_marker: z.string(),
  })
  .passthrough();
export type KgCommunitySummaryView = z.infer<typeof KgCommunitySummaryViewSchema>;

export const KgSearchResultSchema = z
  .object({
    query: z.string(),
    mode: z.string().min(1),
    results: z.array(KgSearchHitSchema).default([]),
    total_candidates: z.number().int().nonnegative(),
    legs: KgSearchLegsReportSchema,
    communities: z.array(KgCommunitySummaryViewSchema).optional(),
  })
  .passthrough();
export type KgSearchResult = z.infer<typeof KgSearchResultSchema>;

export const KgPathResultSchema = z
  .object({
    found: z.boolean(),
    from: KgEntityViewSchema,
    to: KgEntityViewSchema,
    hops: z.number().int().nonnegative(),
    path: z.array(KgPathHopSchema).default([]),
    fenced_evidence: z.string().nullable().optional(),
    fence_marker: z.string().nullable().optional(),
    truncated: z.boolean(),
  })
  .passthrough();
export type KgPathResult = z.infer<typeof KgPathResultSchema>;

export const KgTimelineEntrySchema = z
  .object({
    direction: z.string().min(1),
    fact: KgFactViewSchema,
    counterparty_external_id: z.string().nullable().optional(),
    counterparty_label: z.string().nullable().optional(),
  })
  .passthrough();
export type KgTimelineEntry = z.infer<typeof KgTimelineEntrySchema>;

export const KgEntityTimelineResultSchema = z
  .object({
    entity: KgEntityViewSchema,
    timeline: z.array(KgTimelineEntrySchema).default([]),
    count: z.number().int().nonnegative(),
    truncated: z.boolean(),
  })
  .passthrough();
export type KgEntityTimelineResult = z.infer<typeof KgEntityTimelineResultSchema>;

export const KgExportCountsSchema = z
  .object({
    classes: z.number().int().nonnegative(),
    predicates: z.number().int().nonnegative(),
    entities: z.number().int().nonnegative(),
    facts: z.number().int().nonnegative(),
  })
  .passthrough();
export type KgExportCounts = z.infer<typeof KgExportCountsSchema>;

export const KgExportResultSchema = z
  .object({
    format: z.string().min(1),
    content_type: z.string().min(1),
    adapter_version: z.string().nullable().optional(),
    document: z.unknown().optional(),
    text: z.string().nullable().optional(),
    counts: KgExportCountsSchema,
    truncated: z.boolean(),
  })
  .passthrough();
export type KgExportResult = z.infer<typeof KgExportResultSchema>;

export const KgImportCountsSchema = z
  .object({
    classes: z.number().int().nonnegative(),
    predicates: z.number().int().nonnegative(),
    entities: z.number().int().nonnegative(),
    aliases: z.number().int().nonnegative(),
    facts: z.number().int().nonnegative(),
    total: z.number().int().nonnegative(),
  })
  .passthrough();
export type KgImportCounts = z.infer<typeof KgImportCountsSchema>;

export const KgDroppedRecordSchema = z
  .object({
    index: z.number().int().nonnegative(),
    record_type: z.string(),
    reason: z.string(),
    detail: z.string(),
  })
  .passthrough();
export type KgDroppedRecord = z.infer<typeof KgDroppedRecordSchema>;

export const KgImportResultSchema = z
  .object({
    dry_run: z.boolean(),
    format: z.string().min(1),
    created: KgImportCountsSchema,
    merged: KgImportCountsSchema,
    dropped: z.array(KgDroppedRecordSchema).default([]),
    warnings: z.array(z.string()).optional(),
  })
  .passthrough();
export type KgImportResult = z.infer<typeof KgImportResultSchema>;

export const KgProposedMergeViewSchema = z
  .object({
    edge_id: z.string().min(1),
    src_id: z.string().min(1),
    src_external_id: z.string().min(1),
    src_label: z.string().nullable().optional(),
    dst_id: z.string().min(1),
    dst_external_id: z.string().min(1),
    dst_label: z.string().nullable().optional(),
    valid_from: z.string(),
    asserted_by: z.string(),
    asserted_by_kind: z.string(),
    score: z.number().nullable().optional(),
    details: z.unknown(),
  })
  .passthrough();
export type KgProposedMergeView = z.infer<typeof KgProposedMergeViewSchema>;

export const KgProposedContradictionViewSchema = z
  .object({
    edge_id: z.string().min(1),
    src_id: z.string().min(1),
    src_external_id: z.string().min(1),
    dst_id: z.string().min(1),
    dst_external_id: z.string().min(1),
    valid_from: z.string(),
    asserted_by: z.string(),
    asserted_by_kind: z.string(),
    details: z.unknown(),
  })
  .passthrough();
export type KgProposedContradictionView = z.infer<typeof KgProposedContradictionViewSchema>;

export const KgReviewQueueResultSchema = z
  .object({
    proposed_facts: z.array(KgFactViewSchema).default([]),
    proposed_merges: z.array(KgProposedMergeViewSchema).default([]),
    proposed_contradictions: z.array(KgProposedContradictionViewSchema).default([]),
  })
  .passthrough();
export type KgReviewQueueResult = z.infer<typeof KgReviewQueueResultSchema>;

export const KgModelExtractResultSchema = z
  .object({
    episode_id: z.string().min(1),
    extractor: z.string(),
    extractor_version: z.string(),
    effective_accept_threshold: z.number(),
    dry_run: z.boolean(),
    entities_extracted: z.number().int().nonnegative(),
    entities_created: z.number().int().nonnegative(),
    proposed_merges: z.array(z.record(z.string(), z.unknown())).default([]),
    facts_written: z.number().int().nonnegative(),
    facts_active: z.number().int().nonnegative(),
    facts_proposed: z.number().int().nonnegative(),
    facts_duplicate: z.number().int().nonnegative(),
    dropped: z.array(z.record(z.string(), z.unknown())).default([]),
    truncation: z.record(z.string(), z.unknown()),
  })
  .passthrough();
export type KgModelExtractResult = z.infer<typeof KgModelExtractResultSchema>;

// ---------------------------------------------------------------------------
// Tool parameter types (mirror Rust #[serde(deny_unknown_fields)] args)
// ---------------------------------------------------------------------------

export type KgOntologyGetParams = {
  kind?: "class" | "predicate";
  name?: string;
  include_drafts?: boolean;
  include_retired?: boolean;
};

export type KgClassDraftInput = {
  name: string;
  parent: string;
  description?: string;
};

export type KgPredicateDraftInput = {
  name: string;
  inverse_name?: string;
  domain: string;
  range_class?: string;
  range_datatype?: "string" | "integer" | "decimal" | "boolean" | "date" | "url" | "json";
  cardinality: "one" | "many";
  temporal?: boolean;
  symmetric?: boolean;
  lifecycle?: "topical" | "lineage";
  description?: string;
};

export type KgOntologyProposeParams =
  | { class: KgClassDraftInput; predicate?: undefined }
  | { predicate: KgPredicateDraftInput; class?: undefined };

export type KgOntologyPublishParams = {
  kind: "class" | "predicate";
  name: string;
};

export type KgEntityGetParams = {
  id: string;
};

export type KgEntityUpsertParams = {
  class: string;
  label: string;
  aliases?: string[];
  keys?: string[];
  visibility?: "org" | "private";
};

export type KgEntityMergeParams = {
  survivor: string;
  merged: string;
};

export type KgEntityUnmergeParams = {
  entity: string;
};

export type KgFactSourceInput = {
  episode_id: string;
  span?: Record<string, unknown>;
  extractor: string;
  extractor_version: string;
  confidence: number;
};

export type KgFactAssertParams = {
  subject: string;
  predicate: string;
  object?: string;
  literal?: unknown;
  world_from?: string;
  world_to?: string;
  confidence?: number;
  sources?: KgFactSourceInput[];
};

export type KgFactReviewParams = {
  fact_id: string;
  decision: "accept" | "reject";
  reason?: string;
};

export type KgFactsParams = {
  subject?: string;
  predicate?: string;
  object?: string;
  literal?: unknown;
  as_of?: string;
  world_at?: string;
  include_proposed?: boolean;
  limit?: number;
};

export type KgIngestParams = {
  source?: "memory" | "vault" | "all";
  source_ids?: string[];
  limit?: number;
  force?: boolean;
};

export type KgSearchParams = {
  query: string;
  classes?: string[];
  predicates?: string[];
  world_at?: string;
  as_of?: string;
  mode?: "local" | "global";
  include_proposed?: boolean;
  max_results?: number;
  explain?: boolean;
  skip_hubs_over?: number;
};

export type KgPathParams = {
  from: string;
  to: string;
  predicates?: string[];
  world_at?: string;
  as_of?: string;
  include_proposed?: boolean;
  max_hops?: number;
  skip_hubs_over?: number;
};

export type KgEntityTimelineParams = {
  entity: string;
  predicates?: string[];
  as_of?: string;
  include_proposed?: boolean;
  limit?: number;
};

export type KgExportParams = {
  format?: "jsonld" | "ossie_json" | "ossie_yaml" | "turtle" | "okf";
  class?: string;
  include_proposed?: boolean;
  as_of?: string;
  world_at?: string;
  max_entities?: number;
  max_facts?: number;
  max_notes?: number;
  max_wiki_pages?: number;
  max_log_entries?: number;
};

export type KgImportParams = {
  format?: "jsonld" | "jsonl" | "okf";
  data: unknown;
  dry_run?: boolean;
  publish_ontology?: boolean;
  source_ref?: string;
  visibility?: "org" | "private";
};

export type KgReviewQueueParams = {
  include_facts?: boolean;
  include_merges?: boolean;
  include_contradictions?: boolean;
  limit?: number;
};

export type KgModelExtractParams = {
  episode_id: string;
  title?: string;
  content: string;
  visibility?: "org" | "private";
  dry_run?: boolean;
};
