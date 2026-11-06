import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  BrowserRequestIdSchema,
  ProjectIdSchema,
  PluginIdSchema,
  OperationIdSchema,
  IdempotencyKeySchema,
  RunIdSchema,
} from './identity.js';
import { RunLifecycleStateSchema } from './lifecycle.js';

/**
 * B02-A secure pairing and durable-intent contracts (additive; schema version 1).
 * These are used only by the secure daemon mode, which authenticates with an
 * Authorization header; the legacy LoopbackHttpRequestV1 body-token contract is unchanged.
 */

export const PROMPT_MAX_UTF8_BYTES = 16384;

/** chrome-extension:// followed by exactly 32 letters in [a-p]; no path, query, userinfo or fragment. */
export const EXTENSION_ORIGIN_PATTERN = /^chrome-extension:\/\/[a-p]{32}$/;
export const ExtensionOriginSchema = z.string().regex(EXTENSION_ORIGIN_PATTERN);

export const PairCompleteRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  challengeId: z.string().min(1).max(128),
  code: z.string().min(1).max(128),
});
export type PairCompleteRequestV1 = z.infer<typeof PairCompleteRequestV1Schema>;

export const PairCompleteResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  principalId: z.string().min(1),
  bearerToken: z.string().min(1),
  pairedOrigin: z.string().min(1),
  expiresAt: z.string().datetime(),
});
export type PairCompleteResponseV1 = z.infer<typeof PairCompleteResponseV1Schema>;

const promptSchemaWithCap = (maxBytes: number) =>
  z
    .string()
    .refine((s) => s.trim().length > 0, { message: 'prompt must not be whitespace-only' })
    .refine(
      (s) => {
        const n = Buffer.byteLength(s, 'utf8');
        return n >= 1 && n <= maxBytes;
      },
      { message: `prompt must be 1..${maxBytes} UTF-8 bytes` }
    );

/**
 * SW-053: the HTTP ceiling for an operation that declares the stdin_utf8 input transport (equals STDIN_MAX_BYTES_V1). The default
 * ceiling above is unchanged; the route applies this larger one ONLY when trusted composition says the operation allows it.
 */
export const PROMPT_MAX_UTF8_BYTES_STDIN_V1 = 32768;

const prepareIntentShape = (maxBytes: number) => ({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema,
  operationId: OperationIdSchema,
  idempotencyKey: IdempotencyKeySchema,
  params: z.strictObject({ prompt: promptSchemaWithCap(maxBytes) }),
  requestedAt: z.string().datetime(),
  requiresUserApproval: z.literal(true),
});

export const PrepareIntentRequestV1Schema = z.strictObject(prepareIntentShape(PROMPT_MAX_UTF8_BYTES));
/** Same envelope with the larger stdin-operation prompt ceiling; the route still enforces the per-operation cap. */
export const PrepareIntentRequestStdinV1Schema = z.strictObject(prepareIntentShape(PROMPT_MAX_UTF8_BYTES_STDIN_V1));
export type PrepareIntentRequestV1 = z.infer<typeof PrepareIntentRequestV1Schema>;

export const PrepareIntentResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  requestId: BrowserRequestIdSchema,
  runId: RunIdSchema,
  lifecycleState: z.literal('AWAITING_USER_APPROVAL'),
  duplicate: z.boolean(),
  createdAt: z.string().datetime(),
});
export type PrepareIntentResponseV1 = z.infer<typeof PrepareIntentResponseV1Schema>;

export const RunStatusResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  runId: RunIdSchema,
  lifecycleState: RunLifecycleStateSchema,
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type RunStatusResponseV1 = z.infer<typeof RunStatusResponseV1Schema>;

/**
 * B02-D: read-only status lookup by POST. Chromium sends no Origin header on a GET from an extension
 * worker but does on a JSON POST, so POST /v1/runs/:runId/status carries the exact-Origin binding.
 * The body is only the schema version; the run id is in the path. The response is RunStatusResponseV1.
 */
export const RunStatusReadRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
});
export type RunStatusReadRequestV1 = z.infer<typeof RunStatusReadRequestV1Schema>;

/** B02-B: one-time trusted-challenge approval (queues a run; never launches anything). */
export const ApproveRunRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  approvalId: z.string().min(1).max(128),
  approvalCode: z.string().min(1).max(128),
});
export type ApproveRunRequestV1 = z.infer<typeof ApproveRunRequestV1Schema>;

/** B02-B: cancellation of a pending or queued run. The reason is validated but never persisted or echoed. */
export const CancelPendingRunRequestV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  reason: z.string().trim().min(1).max(128),
});
export type CancelPendingRunRequestV1 = z.infer<typeof CancelPendingRunRequestV1Schema>;

export const RunDecisionResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  runId: RunIdSchema,
  lifecycleState: z.enum(['QUEUED', 'CANCELLED']),
  updatedAt: z.string().datetime(),
  duplicate: z.boolean(),
});
/** SW-053: cancel of a run that is already starting/running was accepted and persisted; the terminal state arrives via status. */
export const RunCancelAcceptedResponseV1Schema = z.strictObject({
  schemaVersion: SchemaVersionV1Schema,
  runId: RunIdSchema,
  lifecycleState: z.literal('CANCEL_REQUESTED'),
  updatedAt: z.string().datetime(),
});
export type RunCancelAcceptedResponseV1 = z.infer<typeof RunCancelAcceptedResponseV1Schema>;

export type RunDecisionResponseV1 = z.infer<typeof RunDecisionResponseV1Schema>;
