import { z } from 'zod';
import {
  SchemaVersionV1Schema,
  RunIdSchema,
  ProjectIdSchema,
  PluginIdSchema,
  OperationIdSchema,
  IdempotencyKeySchema,
  ArtifactIdSchema,
} from './identity.js';
import { NormalizedResultSchema } from './plugin.js';

/**
 * The 11 canonical run lifecycle states.
 */
export const RunLifecycleStateSchema = z.enum([
  'CREATED',
  'AWAITING_USER_APPROVAL',
  'QUEUED',
  'STARTING',
  'RUNNING',
  'WAITING_AGENT_APPROVAL',
  'CANCEL_REQUESTED',
  'COMPLETED',
  'FAILED',
  'CANCELLED',
  'UNKNOWN',
]);
export type RunLifecycleState = z.infer<typeof RunLifecycleStateSchema>;

/**
 * Valid lifecycle transitions frozen consistent with ARCHITECTURE.md.
 */
export const VALID_LIFECYCLE_TRANSITIONS: Readonly<
  Record<RunLifecycleState, ReadonlySet<RunLifecycleState>>
> = {
  CREATED: new Set(['AWAITING_USER_APPROVAL', 'QUEUED', 'CANCELLED']),
  AWAITING_USER_APPROVAL: new Set(['QUEUED', 'CANCELLED', 'FAILED']),
  QUEUED: new Set(['STARTING', 'CANCEL_REQUESTED', 'CANCELLED']),
  STARTING: new Set(['RUNNING', 'CANCEL_REQUESTED', 'FAILED', 'UNKNOWN']),
  RUNNING: new Set([
    'WAITING_AGENT_APPROVAL',
    'CANCEL_REQUESTED',
    'COMPLETED',
    'FAILED',
    'UNKNOWN',
  ]),
  WAITING_AGENT_APPROVAL: new Set([
    'RUNNING',
    'CANCEL_REQUESTED',
    'CANCELLED',
    'FAILED',
    'UNKNOWN', // Planner-authorized additive edge (SW-032): uncertain execution lost across a restart
  ]),
  CANCEL_REQUESTED: new Set([
    'CANCELLED',
    'COMPLETED', // Allowed when process completion races with cancellation intent
    'FAILED',
    'UNKNOWN',
  ]),
  COMPLETED: new Set([]),
  FAILED: new Set([]),
  CANCELLED: new Set([]),
  UNKNOWN: new Set([]),
};

export const TERMINAL_LIFECYCLE_STATES: ReadonlySet<RunLifecycleState> = new Set([
  'COMPLETED',
  'FAILED',
  'CANCELLED',
  'UNKNOWN',
]);

/**
 * Core Invariants:
 * 1. UNKNOWN is not equivalent to failure or successful completion.
 * 2. Successful process exit does NOT prove application validation PASS.
 */
export const isTerminalLifecycleState = (state: RunLifecycleState): boolean => {
  return TERMINAL_LIFECYCLE_STATES.has(state);
};

export const isValidLifecycleTransition = (
  from: RunLifecycleState,
  to: RunLifecycleState
): boolean => {
  const allowed = VALID_LIFECYCLE_TRANSITIONS[from];
  return allowed ? allowed.has(to) : false;
};

export class InvalidLifecycleTransitionError extends Error {
  readonly fromState: RunLifecycleState;
  readonly toState: RunLifecycleState;

  constructor(from: RunLifecycleState, to: RunLifecycleState) {
    super(`Invalid run lifecycle transition from ${from} to ${to}`);
    this.name = 'InvalidLifecycleTransitionError';
    this.fromState = from;
    this.toState = to;
  }
}

export const assertValidLifecycleTransition = (
  from: RunLifecycleState,
  to: RunLifecycleState
): void => {
  if (!isValidLifecycleTransition(from, to)) {
    throw new InvalidLifecycleTransitionError(from, to);
  }
};

/**
 * Durable Run Record contract.
 */
export const RunLifecycleRecordV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  runId: RunIdSchema,
  projectId: ProjectIdSchema,
  pluginId: PluginIdSchema,
  operationId: OperationIdSchema,
  idempotencyKey: IdempotencyKeySchema,
  currentState: RunLifecycleStateSchema,
  history: z.array(
    z.object({
      state: RunLifecycleStateSchema,
      timestamp: z.string().datetime(),
      reason: z.string().optional(),
    })
  ),
  cancellationRacingWithCompletion: z.boolean().default(false),
});
export type RunLifecycleRecordV1 = z.infer<typeof RunLifecycleRecordV1Schema>;

/**
 * Implementation validation statuses.
 * Invariant: Process exit code 0 or driver completion does NOT prove implementation validation PASS.
 * Grounded solely in actual tests, reports, and verifiable evidence.
 */
export const ImplementationValidationStatusSchema = z.enum([
  'PASS',
  'NEEDS_CORRECTION',
  'BLOCKED',
  'NOT_VERIFIED',
]);
export type ImplementationValidationStatus = z.infer<
  typeof ImplementationValidationStatusSchema
>;

/**
 * Standard externally visible run outcome record separating:
 * 1. Process outcome: whether CLI exited 0, failed, timed out, or was canceled.
 * 2. Implementation validation: PASS, NEEDS_CORRECTION, BLOCKED, or NOT_VERIFIED.
 * 3. Evidence: immutable artifact digests, Git baselines, and executed commands.
 */
export const RunOutcomeRecordV1Schema = z.object({
  schemaVersion: SchemaVersionV1Schema,
  runId: RunIdSchema,
  projectId: ProjectIdSchema,
  processOutcome: NormalizedResultSchema,
  validationStatus: ImplementationValidationStatusSchema,
  evidence: z.object({
    artifactIds: z.array(ArtifactIdSchema),
    gitBaselineCommit: z.string().optional(),
    gitCurrentCommit: z.string().optional(),
    executedCommands: z.array(z.string()).optional(),
  }),
  recordedAt: z.string().datetime(),
});
export type RunOutcomeRecordV1 = z.infer<typeof RunOutcomeRecordV1Schema>;
