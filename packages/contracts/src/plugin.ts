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
 * Declaration of a single plugin operation.
 */
export const PluginOperationV1Schema = z.object({
  id: OperationIdSchema,
  name: z.string().min(1),
  description: z.string().min(1),
  effectClass: EffectClassSchema,
  inputSchema: z.record(z.string(), z.unknown()),
  executablePolicy: ExecutablePolicyV1Schema,
  timeoutMs: z.number().int().positive(),
  outputBounds: OutputBoundsV1Schema,
  projectCwdRequired: z.boolean(),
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
