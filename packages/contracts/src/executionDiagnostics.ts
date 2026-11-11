import { z } from 'zod';

/**
 * SW-068 execution observability contract (shared by C05 coordinator, C06 process host + provider adapters, C09 storage and the presentation layers).
 *
 * Failure taxonomy: ONE generic vocabulary for every external CLI (Codex today; Claude and custom drivers later). A classification always says HOW the category
 * was reached, because "a known exit code" is not "a known reason":
 *   OBSERVED_ERROR_TEXT  a structured CLI event, stderr or host fact states the problem (the matched evidence is referenced by sequence number);
 *   OBSERVED_HOST_FACT   the process host/supervisor itself observed it (timeout, cancel, spawn failure, stdin not delivered, tree not confirmed);
 *   INFERRED             a cause is suggested by circumstances only (never presented as proven);
 *   NOT_DETERMINED       the failure is real but its cause is not known (for example: exit code 1 and nothing explanatory was emitted).
 */
export const EXECUTION_FAILURE_CATEGORIES = [
  'EXECUTABLE_INVALID',
  'AUTHENTICATION_FAILURE',
  'AUTHORIZATION_FAILURE',
  'NETWORK_OR_TLS_FAILURE',
  'PROVIDER_REJECTION',
  'RATE_OR_USAGE_LIMIT',
  'SANDBOX_FAILURE',
  'PROCESS_START_FAILURE',
  'PROCESS_EXIT_FAILURE',
  'TIMEOUT',
  'CANCELLED',
  'EVENT_PROTOCOL_ERROR',
  'UNKNOWN_OUTCOME',
  'UNCLASSIFIED_FAILURE',
] as const;
export const ExecutionFailureCategorySchema = z.enum(EXECUTION_FAILURE_CATEGORIES);
export type ExecutionFailureCategory = z.infer<typeof ExecutionFailureCategorySchema>;

export const CLASSIFICATION_BASES = ['OBSERVED_ERROR_TEXT', 'OBSERVED_HOST_FACT', 'INFERRED', 'NOT_DETERMINED'] as const;
export const ClassificationBasisSchema = z.enum(CLASSIFICATION_BASES);
export type ClassificationBasis = z.infer<typeof ClassificationBasisSchema>;

export const ExecutionClassificationSchema = z.strictObject({
  /** null = the execution did not fail (no category applies). */
  category: ExecutionFailureCategorySchema.nullable(),
  basis: ClassificationBasisSchema,
  /** True only when an observed message or host fact names the cause. A bare exit code never makes this true. */
  causeDetermined: z.boolean(),
  /** Stable rule id that matched (for example "text:tls-certificate") or the host fact ("host:timeout"). */
  rule: z.string().regex(/^[A-Za-z0-9:_.-]{1,64}$/),
  /** Sequence numbers of the evidence events that support the classification (bounded). */
  evidenceSeq: z.array(z.number().int().min(1)).max(8),
  /** The last stage confirmed to have succeeded before the failure. */
  lastConfirmedStage: z.string().regex(/^[A-Z][A-Z0-9_]{1,40}$/),
  /** Provider-specific, already redacted, bounded detail (never a generic field: the category is the contract). */
  providerDetail: z.string().max(300).nullable(),
});
export type ExecutionClassification = z.infer<typeof ExecutionClassificationSchema>;

/** What the application shows about a failed execution, directly: the category and the correlation id under which the evidence is stored. */
export const ExecutionFailureViewSchema = z.strictObject({
  category: ExecutionFailureCategorySchema,
  basis: ClassificationBasisSchema,
  causeDetermined: z.boolean(),
  correlationId: z.string().regex(/^corr\.[A-Za-z0-9_-]{8,40}$/),
});
export type ExecutionFailureView = z.infer<typeof ExecutionFailureViewSchema>;

export const EVIDENCE_EVENT_KINDS = ['LIFECYCLE', 'STDOUT', 'STDERR', 'PARSER', 'NOTE'] as const;
export type EvidenceEventKind = (typeof EVIDENCE_EVENT_KINDS)[number];

/** Hard bounds of the evidence store (per run). Output beyond them is COUNTED, never silently dropped, and the truncation is itself evidence. */
export const EVIDENCE_LIMITS = Object.freeze({
  maxEventsPerRun: 400,
  maxLineChars: 600,
  maxStreamCharsPerRun: 32_768,
  maxConfigJsonChars: 4096,
  /** Retention: evidence older than this is deleted by the daemon at start. */
  retentionDays: 30,
});

/** The shareable (redacted) export of one execution's evidence. */
export const ExecutionEvidenceExportSchema = z.strictObject({
  schemaVersion: z.literal(1),
  correlationId: z.string(),
  runId: z.string(),
  exportedAt: z.string(),
  driver: z.string(),
  outputProfile: z.string().nullable(),
  operationId: z.string(),
  executableSha256: z.string(),
  launch: z.record(z.string(), z.unknown()),
  lifecycleState: z.string(),
  lastStage: z.string(),
  classification: ExecutionClassificationSchema.nullable(),
  classificationComputedAt: z.enum(['FINALIZATION', 'EXPORT']),
  events: z.array(z.strictObject({ seq: z.number(), ts: z.string(), kind: z.string(), stage: z.string().nullable(), data: z.string(), truncated: z.boolean() })).max(EVIDENCE_LIMITS.maxEventsPerRun),
  notes: z.array(z.string()).max(20),
});
export type ExecutionEvidenceExport = z.infer<typeof ExecutionEvidenceExportSchema>;

/**
 * SW-071 TASK VERDICT: four SEPARATE dimensions that must never be collapsed into one "success". An exit code of 0 proves only that the process ended; it does not prove the model
 * finished the task, that a tool request was permitted, or that the answer is right. `repositoryInspection` is PROVEN only when a tool call that read the repository actually
 * completed AND the independently computed answer matches; a refused tool call can never be reported as an inspection, whatever the answer says.
 */
export const TASK_VERDICT_PROCESS = ['SUCCEEDED', 'FAILED', 'NOT_OBSERVED'] as const;
export const TASK_VERDICT_MODEL = ['COMPLETED', 'NO_FINAL_MESSAGE', 'NOT_OBSERVED'] as const;
export const TASK_VERDICT_TOOL = ['NOT_REQUESTED', 'SUCCEEDED', 'PARTIAL', 'REFUSED', 'FAILED', 'NOT_OBSERVED'] as const;
export const TASK_VERDICT_ANSWER = ['CORRECT', 'INCORRECT', 'NOT_CHECKED'] as const;
export const TASK_VERDICT_INSPECTION = ['PROVEN', 'REFUSED', 'NOT_PROVEN'] as const;

export const TaskVerdictSchema = z.strictObject({
  process: z.enum(TASK_VERDICT_PROCESS),
  model: z.enum(TASK_VERDICT_MODEL),
  tool: z.enum(TASK_VERDICT_TOOL),
  answer: z.enum(TASK_VERDICT_ANSWER),
  repositoryInspection: z.enum(TASK_VERDICT_INSPECTION),
  toolCounts: z.strictObject({ requested: z.number().int().min(0), completed: z.number().int().min(0), refused: z.number().int().min(0), failed: z.number().int().min(0) }),
  /** Evidence sequence numbers behind the tool dimension (bounded). */
  toolEvidenceSeq: z.array(z.number().int().min(1)).max(8),
});
export type TaskVerdict = z.infer<typeof TaskVerdictSchema>;
