import { z } from 'zod';

/**
 * SW-074 provider-neutral, read-only, run-scoped project access contract.
 *
 * Owner of the SCHEMAS (packages/contracts is the single cross-component schema authority). The reader lives in C07 (apps/daemon/src/context/projectReadService.ts), the
 * capability issuer in C07 (projectReadIssuer.ts), the stdio MCP adapter in the MCP transport directory, and ONLY the Codex-specific configuration in the Codex driver.
 * The server itself is dependency-free and validates by hand; tests pin it against these schemas so the two cannot drift.
 */

export const PROJECT_READ_PROTOCOL = 'my-centcom.project-read/1' as const;
/** MCP revisions the adapter will speak (newest first). It answers with the client's revision when it is in this list, otherwise with the newest. */
export const PROJECT_READ_MCP_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'] as const;
export const PROJECT_READ_SERVER_NAME = 'centcom-project-read' as const;
/** The exact name Codex registers the server under (mcp_servers.<name>). */
export const PROJECT_READ_CODEX_SERVER_ID = 'centcom_project' as const;
export const PROJECT_READ_ENV_CAPABILITY = 'CENTCOM_PROJECT_READ_CAPABILITY' as const;
/** Optional test/override location of the audit directory. Production never sets it: the adapter appends to <TEMP>/mcp-audit, which the daemon creates before launch. */
export const PROJECT_READ_ENV_AUDIT_DIR = 'CENTCOM_PROJECT_READ_AUDIT_DIR' as const;
export const PROJECT_READ_AUDIT_SUBDIR = 'mcp-audit' as const;

export const PROJECT_READ_TOOLS = ['list_project_entries', 'read_project_text', 'get_project_file_metadata'] as const;
export type ProjectReadTool = (typeof PROJECT_READ_TOOLS)[number];
/** SW-080: the proposal tool is NOT a read tool and is never part of PROJECT_READ_TOOLS. A capability carries it only when a PROPOSE grant authorized it for that run. */
export const PROJECT_PROPOSE_TOOLS = ['propose_change'] as const;
export const PROJECT_CAPABILITY_TOOLS = [...PROJECT_READ_TOOLS, ...PROJECT_PROPOSE_TOOLS] as const;
/** Directory (under the run's TEMP) where the adapter records submitted proposals; the daemon ingests and re-validates them. */
export const PROJECT_PROPOSAL_SUBDIR = 'mcp-proposals' as const;

export const PROJECT_READ_LIMITS = Object.freeze({
  /** Longest relative path accepted (characters) and deepest nesting. */
  maxPathChars: 260,
  maxSegments: 32,
  maxSegmentChars: 120,
  /** A file larger than this is refused outright (it is hashed in full for the digest). */
  maxFileBytes: 1_048_576,
  /** One text response. */
  maxReadBytes: 32_768,
  defaultReadBytes: 16_384,
  maxListEntries: 200,
  defaultListEntries: 100,
  /** Whole-capability budgets (per MCP server process). */
  maxRequests: 200,
  maxTotalResponseBytes: 524_288,
  maxLineBytes: 65_536,
  maxLifetimeMs: 15 * 60 * 1000,
  /** How long a descriptor may be trusted without being re-read (0 = re-read on every request). */
  recheckIntervalMs: 0,
});

export const PROJECT_READ_DENIAL_CODES = [
  'CAPABILITY_INVALID', 'CAPABILITY_EXPIRED', 'CAPABILITY_REVOKED', 'CAPABILITY_MISMATCH', 'PROJECT_ROOT_INVALID',
  'ARGUMENTS_INVALID', 'PATH_INVALID', 'PATH_TRAVERSAL', 'PATH_ABSOLUTE', 'PATH_ALTERNATE_SYNTAX', 'PATH_DEVICE', 'PATH_STREAM',
  'PATH_DENIED_POLICY', 'PATH_NOT_FOUND', 'PATH_ESCAPES_ROOT', 'PATH_LINK', 'PATH_HARDLINK', 'NOT_A_FILE', 'NOT_A_DIRECTORY',
  'FILE_TOO_LARGE', 'BINARY_CONTENT', 'INVALID_ENCODING', 'OFFSET_INVALID', 'FILE_CHANGED_DURING_READ',
  'REQUEST_BUDGET_EXHAUSTED', 'RESPONSE_BUDGET_EXHAUSTED', 'AUDIT_UNAVAILABLE', 'TOOL_UNKNOWN', 'READ_FAILED',
  'PROPOSAL_BUDGET_EXHAUSTED', 'PROPOSAL_DUPLICATE', 'PROPOSAL_WRITE_FAILED',
] as const;
export type ProjectReadDenialCode = (typeof PROJECT_READ_DENIAL_CODES)[number];

/** The run-scoped capability descriptor. Written ONLY by the daemon after C03 authorization; read-only for the agent identity. */
export const ProjectReadCapabilitySchema = z.strictObject({
  protocol: z.literal(PROJECT_READ_PROTOCOL),
  capabilityId: z.string().regex(/^cap\.[A-Za-z0-9_-]{16,64}$/),
  projectId: z.string().min(1).max(200),
  runId: z.string().min(1).max(200),
  grantId: z.string().min(1).max(200),
  /** Canonical, physical, absolute project root (already realpath-verified by the issuer; re-verified by the server on every request). */
  canonicalRoot: z.string().min(3).max(1024),
  issuedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  tools: z.array(z.enum(PROJECT_CAPABILITY_TOOLS)).min(1).max(PROJECT_CAPABILITY_TOOLS.length),
  /** When true the adapter refuses to start (and refuses every call) unless its hash-chained audit record can be written: evidence before disclosure. */
  auditRequired: z.boolean(),
  limits: z.strictObject({
    maxFileBytes: z.number().int().positive().max(PROJECT_READ_LIMITS.maxFileBytes),
    maxReadBytes: z.number().int().positive().max(PROJECT_READ_LIMITS.maxReadBytes),
    maxListEntries: z.number().int().positive().max(PROJECT_READ_LIMITS.maxListEntries),
    maxRequests: z.number().int().positive().max(PROJECT_READ_LIMITS.maxRequests),
    maxTotalResponseBytes: z.number().int().positive().max(PROJECT_READ_LIMITS.maxTotalResponseBytes),
  }),
});
export type ProjectReadCapability = z.infer<typeof ProjectReadCapabilitySchema>;

const RelPath = z.string().min(1).max(PROJECT_READ_LIMITS.maxPathChars);

export const ListProjectEntriesInputSchema = z.strictObject({
  path: RelPath.optional(),
  limit: z.number().int().min(1).max(PROJECT_READ_LIMITS.maxListEntries).optional(),
});
export const ReadProjectTextInputSchema = z.strictObject({
  path: RelPath,
  offset: z.number().int().min(0).max(PROJECT_READ_LIMITS.maxFileBytes).optional(),
  max_bytes: z.number().int().min(1).max(PROJECT_READ_LIMITS.maxReadBytes).optional(),
});
export const GetProjectFileMetadataInputSchema = z.strictObject({ path: RelPath });

export const PROJECT_READ_INPUT_SCHEMAS = Object.freeze({
  list_project_entries: ListProjectEntriesInputSchema,
  read_project_text: ReadProjectTextInputSchema,
  get_project_file_metadata: GetProjectFileMetadataInputSchema,
});

const Sha = z.string().regex(/^[a-f0-9]{64}$/);
const Provenance = z.strictObject({
  protocol: z.literal(PROJECT_READ_PROTOCOL),
  projectId: z.string(), runId: z.string(), capabilityId: z.string(),
  observedAt: z.string().datetime(),
});

export const ListProjectEntriesResultSchema = z.strictObject({
  provenance: Provenance,
  path: z.string(),
  entries: z.array(z.strictObject({ name: z.string(), kind: z.enum(['file', 'directory']), sizeBytes: z.number().int().nonnegative().nullable() })),
  truncated: z.boolean(),
  omittedByPolicy: z.number().int().nonnegative(),
});
export const ReadProjectTextResultSchema = z.strictObject({
  provenance: Provenance,
  path: z.string(),
  encoding: z.literal('utf-8'),
  offset: z.number().int().nonnegative(),
  returnedBytes: z.number().int().nonnegative(),
  nextOffset: z.number().int().nonnegative().nullable(),
  fileSizeBytes: z.number().int().nonnegative(),
  fileSha256: Sha,
  returnedSha256: Sha,
  fileIdentity: z.string(),
  truncated: z.boolean(),
  text: z.string(),
});
export const GetProjectFileMetadataResultSchema = z.strictObject({
  provenance: Provenance,
  path: z.string(),
  sizeBytes: z.number().int().nonnegative(),
  sha256: Sha,
  fileIdentity: z.string(),
  modifiedAt: z.string().datetime(),
  looksLikeText: z.boolean(),
});

/**
 * Durable, content-free audit record of one tool decision. Hash-chained (prev) so a deleted or reordered record is detectable. It NEVER carries file text, the
 * agent-supplied path is reduced to a digest plus a bounded, redacted, display-safe form.
 */
export const ProjectReadAuditRecordSchema = z.strictObject({
  v: z.literal(1),
  seq: z.number().int().nonnegative(),
  at: z.string().datetime(),
  runId: z.string(),
  projectId: z.string(),
  capabilityId: z.string(),
  event: z.enum(['SERVER_START', 'TOOL_CALL', 'SERVER_STOP']),
  tool: z.string().max(64).optional(),
  decision: z.enum(['ALLOWED', 'DENIED']).optional(),
  code: z.string().max(40).optional(),
  pathSha256: Sha.optional(),
  pathDisplay: z.string().max(120).optional(),
  fileSha256: Sha.optional(),
  returnedSha256: Sha.optional(),
  returnedBytes: z.number().int().nonnegative().optional(),
  offset: z.number().int().nonnegative().optional(),
  prev: z.string().regex(/^[a-f0-9]{64}$/),
});
export type ProjectReadAuditRecord = z.infer<typeof ProjectReadAuditRecordSchema>;

/** Result of independently verifying an audit log against ground truth. Never inferred from a model's answer text. */
export const ProjectReadProvenanceSchema = z.strictObject({
  chainIntact: z.boolean(),
  records: z.number().int().nonnegative(),
  allowedReads: z.number().int().nonnegative(),
  refusals: z.number().int().nonnegative(),
  refusalCodes: z.array(z.string()),
  verifiedRead: z.boolean(),
  tokenInToolResult: z.boolean(),
  tokenInPrompt: z.boolean(),
  verdict: z.enum(['TOOL_PROVEN', 'NOT_PROVEN_NO_TOOL_READ', 'NOT_PROVEN_AUDIT_UNTRUSTED', 'NOT_PROVEN_TOKEN_IN_PROMPT', 'NOT_PROVEN_DIGEST_MISMATCH']),
});
export type ProjectReadProvenance = z.infer<typeof ProjectReadProvenanceSchema>;
