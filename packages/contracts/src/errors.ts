import { z } from 'zod';
import { SchemaVersionV1Schema } from './identity.js';

/**
 * Normalized transport and operational error codes.
 * Invariant: Never mix transport failure, process outcome, and implementation validation into one status.
 */
export const ContractErrorCodeSchema = z.enum([
  'UNSUPPORTED_PROTOCOL_VERSION',
  'INVALID_PAYLOAD',
  'MISSING_OR_INVALID_AUTHORIZATION',
  'UNAUTHORIZED_PROJECT_OR_OPERATION',
  'STALE_REQUEST_OR_SELECTION',
  'OFFLINE_OR_UNAVAILABLE_SERVICE',
  'DUPLICATE_OR_CONFLICTING_INVOCATION',
  'DUPLICATE_REQUEST',
  'IDEMPOTENCY_CONFLICT',
  'WORKTREE_BUSY',
  'TIMEOUT',
  'NATIVE_CLI_FAILURE',
  'CANCELLED',
  'UNKNOWN_PROCESS_OUTCOME',
  'CONTENT_BOUNDS_OR_PATH_DENIAL',
  'INTERNAL_ERROR',
]);
export type ContractErrorCode = z.infer<typeof ContractErrorCodeSchema>;

/**
 * Structured transport error contract.
 * Invariant: Preserves correlation identity and explicit error categorization.
 */
export const ContractErrorV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  errorCode: ContractErrorCodeSchema,
  message: z.string().min(1),
  correlationId: z.string().min(1),
  runId: z.string().optional(),
  projectId: z.string().optional(),
  timestamp: z.string().datetime(),
  details: z.record(z.string(), z.unknown()).optional(),
});
export type ContractErrorV1 = z.infer<typeof ContractErrorV1Schema>;

export class ContractError extends Error {
  readonly schemaVersion = 1 as const;
  readonly errorCode: ContractErrorCode;
  readonly correlationId: string;
  readonly runId?: string;
  readonly projectId?: string;
  readonly timestamp: string;
  readonly details?: Record<string, unknown>;

  constructor(payload: {
    errorCode: ContractErrorCode;
    message: string;
    correlationId: string;
    runId?: string;
    projectId?: string;
    details?: Record<string, unknown>;
  }) {
    super(payload.message);
    this.name = 'ContractError';
    this.errorCode = payload.errorCode;
    this.correlationId = payload.correlationId;
    this.runId = payload.runId;
    this.projectId = payload.projectId;
    this.timestamp = new Date().toISOString();
    this.details = payload.details;
  }

  toJSON(): ContractErrorV1 {
    return ContractErrorV1Schema.parse({
      schemaVersion: this.schemaVersion,
      errorCode: this.errorCode,
      message: this.message,
      correlationId: this.correlationId,
      runId: this.runId,
      projectId: this.projectId,
      timestamp: this.timestamp,
      details: this.details,
    });
  }
}
