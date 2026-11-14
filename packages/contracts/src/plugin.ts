import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  PluginIdSchema,
  OperationIdSchema,
  RunIdSchema,
  RunId,
  AgentSessionId,
} from './identity.js';
import {
  EffectClassSchema,
  ExecutablePolicyV1Schema,
  OutputBoundsV1Schema,
} from './effects.js';
import { AuthorizedInvocation } from './invocation.js';
import { NormalizedEvent } from './events.js';

export const PluginKindSchema = z.enum(['command', 'agent']);
const CenterId=z.string().regex(/^[A-Za-z0-9._-]{1,128}$/);
export const CommandCenterRequestSchema=z.discriminatedUnion('action',[
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('snapshot')}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('select'),projectId:CenterId}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('documentation'),toolId:PluginIdSchema,section:z.string().regex(/^[a-z-]{1,64}$/)}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('run'),projectId:CenterId,toolId:PluginIdSchema,operationId:OperationIdSchema,arguments:z.record(z.string(),z.union([z.string().max(4096),z.number(),z.boolean()])),requestId:CenterId}),
  z.strictObject({schemaVersion:z.literal(1),action:z.enum(['status','cancel']),runId:RunIdSchema}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('result'),runId:RunIdSchema,cursor:z.string().regex(/^[A-Za-z0-9_-]{1,2048}$/).optional()}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('revoke-grant'),grantId:CenterId}),
]);
export type CommandCenterRequest=z.infer<typeof CommandCenterRequestSchema>;
const PinnedCliFileSchema=z.strictObject({linkCount:z.number().int().positive().max(1024).optional(),path:z.string().min(1).max(1024),sha256:z.string().regex(/^[a-f0-9]{64}$/),fileId:z.string().max(128),bytes:z.number().int().nonnegative()});
/** Trusted local registration data, never browser-supplied commands or environment. */
export const ReviewedNativePolicySchema=z.strictObject({
  kind:z.literal('native-files-v1'),files:z.array(PinnedCliFileSchema).min(1).max(4000),
  projectFiles:z.array(PinnedCliFileSchema).min(1).max(32),
  absentProjectPaths:z.array(z.string().regex(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/)).max(32),
  projectDirectories:z.array(z.string().regex(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/)).max(32),
  environment:z.record(z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/),z.string().max(1024)),
});
/** Authenticated local review only; never part of the seven model-facing gateway inputs. */
export const InstalledCliReviewRequestSchema=z.discriminatedUnion('action',[
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('list')}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('qualify'),toolId:PluginIdSchema,warningVersion:z.literal('trusted-installed-cli-caller-v1'),acknowledged:z.literal(true)}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('consent'),principalId:CenterId,toolId:PluginIdSchema,operationId:OperationIdSchema,effectClass:z.enum(['read','write_project']),warningVersion:z.literal('trusted-installed-cli-caller-v1'),acknowledged:z.literal(true)}),
  z.strictObject({schemaVersion:z.literal(1),action:z.literal('approve-action'),principalId:CenterId,runId:RunIdSchema,fingerprint:z.string().regex(/^[a-f0-9]{64}$/),acknowledged:z.literal(true)}),
]);
export type InstalledCliReviewRequest=z.infer<typeof InstalledCliReviewRequestSchema>;
export type PluginKind = z.infer<typeof PluginKindSchema>;

/**
 * Distinct lifecycle states of a plugin registration.
 * Invariant: Registered, verified, enabled, and authorized are distinct states.
 * A registered plugin does NOT automatically receive execution permission.
 */
export const PluginStateSchema = z.enum([
  'registered',
  'verified',
  'enabled',
  'authorized',
]);
export type PluginState = z.infer<typeof PluginStateSchema>;

/**
 * Hard ceiling (UTF-8 bytes) for a prompt delivered on a supervised process's stdin (SW-052).
 */
export const STDIN_MAX_BYTES_V1 = 32768;

/**
 * OPTIONAL, additive input transport for an operation (SW-052). Absent means V1 behaviour: the target's stdin is 'ignore' and
 * ExecutablePolicyV1.stdio is unchanged. When present the trusted driver delivers the approved prompt (UTF-8 bytes, at most maxBytes,
 * never more than STDIN_MAX_BYTES_V1) on a private pipe, written once and closed. It is a declaration inside the pinned manifest, so
 * it is covered by the manifest fingerprint; it is never read from a run request.
 */
export const InputTransportV1Schema = z.object({
  kind: z.literal('stdin_utf8'),
  maxBytes: z.number().int().positive().max(STDIN_MAX_BYTES_V1),
});
export type InputTransportV1 = z.infer<typeof InputTransportV1Schema>;

/**
 * Declaration of a single plugin operation.
 */
export const PluginOperationV1Schema = z.object({
  id: OperationIdSchema,
  name: z.string().min(1),
  description: z.string().min(1),
  effectClass: EffectClassSchema,
  inputSchema: z.record(z.string(), z.unknown()),
  outputSchema: z.record(z.string(), z.unknown()).optional(),
  executablePolicy: ExecutablePolicyV1Schema,
  timeoutMs: z.number().int().positive(),
  outputBounds: OutputBoundsV1Schema,
  projectCwdRequired: z.boolean(),
  inputTransport: InputTransportV1Schema.optional(),
});
export type PluginOperationV1 = z.infer<typeof PluginOperationV1Schema>;

/**
 * Advanced agent driver capabilities.
 * Invariant: Advertised only when empirically verified.
 */
export const DriverCapabilitiesV1Schema = z.object({
  supportsSession: z.boolean(),
  supportsApproval: z.boolean(),
  supportsResume: z.boolean(),
  supportsStreaming: z.boolean(),
});
export type DriverCapabilitiesV1 = z.infer<typeof DriverCapabilitiesV1Schema>;

/**
 * Manifest defining a registered plugin and its operations.
 */
export const PluginManifestV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  id: PluginIdSchema,
  kind: PluginKindSchema,
  name: z.string().min(1),
  version: z.string().min(1),
  description: z.string().min(1),
  state: PluginStateSchema,
  operations: z.record(OperationIdSchema, PluginOperationV1Schema),
  capabilities: DriverCapabilitiesV1Schema.optional(),
});
export type PluginManifestV1 = z.infer<typeof PluginManifestV1Schema>;

/** Installed CLI metadata is data; no lifecycle value grants execution authority. */
export const InstalledCliRegistrationSchema = z.strictObject({
  schemaVersion: z.literal(1), toolId: PluginIdSchema, projectId: z.string().min(1).max(128), ownerPrincipalId: z.string().min(1).max(128),
  installedVersion: z.string().regex(/^\d+\.\d+\.\d+(?:[.+-][A-Za-z0-9.-]+)?$/), manifestJson: z.string().max(262144), manifestFingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  executableSha256:z.string().regex(/^[a-f0-9]{64}$/), executableFileId:z.string().min(1).max(128),
  executablePath: z.string().min(1).max(1024), codeInputPaths: z.array(z.string().min(1).max(1024)).max(8),
  codeInputsDigest:z.string().regex(/^[a-f0-9]{64}$/),
  packageRoot: z.string().min(1).max(1024), packageDigest: z.string().regex(/^[a-f0-9]{64}$/),
  reviewedPolicy: ReviewedNativePolicySchema.optional(),
  state: z.enum(['REGISTERED', 'REVIEWED', 'DISABLED', 'REVOKED']), qualification: z.enum(['NOT_VERIFIED', 'QUALIFIED']), enabled: z.boolean(),
  executionProfile: z.literal('TRUSTED_INSTALLED_CLI_CALLER').optional(),
  qualifiedOperations: z.array(OperationIdSchema).max(32).optional(),
  dependencyDigest: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  dependencyFiles: z.array(z.strictObject({path:z.string().min(1).max(1024),sha256:z.string().regex(/^[a-f0-9]{64}$/),fileId:z.string().max(128),bytes:z.number().int().nonnegative()})).max(4000).optional(),
  qualificationEvidence: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  documentation: z.array(z.strictObject({ section: z.string().regex(/^[a-z-]+$/), text: z.string().max(16000), sha256: z.string().regex(/^[a-f0-9]{64}$/), sourceVersion: z.string().max(32), source: z.string().max(128), classification: z.literal('PRIVATE'), capturedAt: z.string().datetime() })).max(12),
  createdAt: z.string().datetime(),
}).superRefine((r,ctx)=>{
  if(r.qualification==='QUALIFIED'&&(!r.executionProfile||!r.dependencyDigest||!r.dependencyFiles?.length||!r.qualifiedOperations?.length||!r.qualificationEvidence))ctx.addIssue({code:'custom',message:'Qualification evidence required'});
  if(r.enabled&&(r.qualification!=='QUALIFIED'||r.state!=='REVIEWED'))ctx.addIssue({code:'custom',message:'Reviewed qualification required'});
});
export type InstalledCliRegistration = z.infer<typeof InstalledCliRegistrationSchema>;

/** Consent data stored on the existing exact grant; not an invocation or a model-supplied approval. */
export const TrustedInstalledCliScopeSchema=z.strictObject({
  schemaVersion:z.literal(1),profile:z.literal('TRUSTED_INSTALLED_CLI_CALLER'),executionIdentity:z.literal('CALLER_TOKEN'),
  principalId:z.string().min(1).max(128),projectId:z.string().min(1).max(128),pluginId:PluginIdSchema,operationId:OperationIdSchema,
  effectClass:z.enum(['read','write_project']),epoch:z.number().int().nonnegative(),expiresAt:z.string().datetime(),
  projectRootSha256:z.string().regex(/^[a-f0-9]{64}$/),outputRootSha256:z.string().regex(/^[a-f0-9]{64}$/),
  executableSha256:z.string().regex(/^[a-f0-9]{64}$/),codeInputsDigest:z.string().regex(/^[a-f0-9]{64}$/),dependencyDigest:z.string().regex(/^[a-f0-9]{64}$/),
  manifestFingerprint:z.string().regex(/^[a-f0-9]{64}$/),qualificationEvidence:z.string().regex(/^[a-f0-9]{64}$/),
  warningVersion:z.literal('trusted-installed-cli-caller-v1'),
});
export type TrustedInstalledCliScope=z.infer<typeof TrustedInstalledCliScopeSchema>;

/**
 * Probe capability report emitted by a plugin driver.
 */
export const CapabilityReportSchema = z.object({
  pluginId: PluginIdSchema,
  installed: z.boolean(),
  installedVersion: z.string().optional(),
  capabilities: DriverCapabilitiesV1Schema,
  details: z.record(z.string(), z.unknown()).optional(),
});
export type CapabilityReport = z.infer<typeof CapabilityReportSchema>;

/**
 * Run receipt returned upon driver invocation.
 */
export const RunReceiptSchema = z.object({
  runId: RunIdSchema,
  pluginId: PluginIdSchema,
  operationId: OperationIdSchema,
  startedAt: z.string().datetime(),
  processId: z.number().int().positive().optional(),
});
export type RunReceipt = z.infer<typeof RunReceiptSchema>;

/**
 * Cancel receipt returned upon cancellation request.
 */
export const CancelReceiptSchema = z.object({
  runId: RunIdSchema,
  cancelledAt: z.string().datetime(),
  acknowledged: z.boolean(),
  processTerminated: z.boolean(),
  reason: z.string().min(1),
});
export type CancelReceipt = z.infer<typeof CancelReceiptSchema>;

/**
 * Normalized result collected after run completes or halts.
 */
export const NormalizedResultSchema = z.object({
  runId: RunIdSchema,
  exitCode: z.number().int(),
  durationMs: z.number().int().nonnegative(),
  outputSummary: z.string(),
  tokenUsage: z
    .object({
      inputTokens: z.number().int().nonnegative().optional(),
      outputTokens: z.number().int().nonnegative().optional(),
      cachedTokens: z.number().int().nonnegative().optional(),
      costUsd: z.number().nonnegative().optional(),
    })
    .optional(),
  completedAt: z.string().datetime(),
});
export type NormalizedResult = z.infer<typeof NormalizedResultSchema>;

/**
 * Required standard driver interface.
 * Baseline invariant: Five methods, non-renegotiable responsibilities.
 * The driver does NOT own project authorization, durable run truth, or artifact shipment policy.
 */
export interface PluginDriver {
  probe(): Promise<CapabilityReport>;
  invoke(request: AuthorizedInvocation): Promise<RunReceipt>;
  observe(runId: RunId): AsyncIterable<NormalizedEvent>;
  cancel(runId: RunId, reason: string): Promise<CancelReceipt>;
  collect(runId: RunId): Promise<NormalizedResult>;
}

/**
 * Advanced agent driver interface extending PluginDriver.
 * Advertises conditional session, turn, and approval operations.
 * Basic CLI drivers and command plugins implement only PluginDriver.
 */
export interface AgentDriver extends PluginDriver {
  submitTurn?(sessionId: AgentSessionId, prompt: string): Promise<RunReceipt>;
  respondToApproval?(runId: RunId, approved: boolean, reason?: string): Promise<void>;
  resumeSession?(sessionId: AgentSessionId): Promise<RunReceipt>;
}
