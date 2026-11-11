import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  type RunLifecycleState,
  RunLifecycleStateSchema,
  VALID_LIFECYCLE_TRANSITIONS,
  TERMINAL_LIFECYCLE_STATES,
  isValidLifecycleTransition,
  assertValidLifecycleTransition,
  InvalidLifecycleTransitionError,
  isTerminalLifecycleState,
  RunOutcomeRecordV1Schema,
  ImplementationValidationStatusSchema,
  SCHEMA_VERSION_V1,
  createRunId,
  createProjectId,
  createArtifactId,
} from '../dist/index.js';

describe('Contracts Run Lifecycle Transition Suite', () => {
  it('Valid standard lifecycle transitions succeed', () => {
    // Standard execution path
    assert.doesNotThrow(() => assertValidLifecycleTransition('CREATED', 'QUEUED'));
    assert.doesNotThrow(() => assertValidLifecycleTransition('QUEUED', 'STARTING'));
    assert.doesNotThrow(() => assertValidLifecycleTransition('STARTING', 'RUNNING'));
    assert.doesNotThrow(() => assertValidLifecycleTransition('RUNNING', 'COMPLETED'));

    // Approval path
    assert.doesNotThrow(() => assertValidLifecycleTransition('CREATED', 'AWAITING_USER_APPROVAL'));
    assert.doesNotThrow(() => assertValidLifecycleTransition('AWAITING_USER_APPROVAL', 'QUEUED'));

    // Agent approval pause and resume path
    assert.doesNotThrow(() => assertValidLifecycleTransition('RUNNING', 'WAITING_AGENT_APPROVAL'));
    assert.doesNotThrow(() => assertValidLifecycleTransition('WAITING_AGENT_APPROVAL', 'RUNNING'));

    // Cancellation path
    assert.doesNotThrow(() => assertValidLifecycleTransition('RUNNING', 'CANCEL_REQUESTED'));
    assert.doesNotThrow(() => assertValidLifecycleTransition('CANCEL_REQUESTED', 'CANCELLED'));

    // Uncertain launch path (ARCHITECTURE.md line 457: STARTING -> UNKNOWN)
    assert.doesNotThrow(() => assertValidLifecycleTransition('STARTING', 'UNKNOWN'));
  });

  it('8. Invalid lifecycle transitions are rejected', () => {
    // Cannot jump from CREATED directly to RUNNING
    assert.equal(isValidLifecycleTransition('CREATED', 'RUNNING'), false);
    assert.throws(
      () => assertValidLifecycleTransition('CREATED', 'RUNNING'),
      InvalidLifecycleTransitionError
    );

    // Cannot jump from CREATED directly to COMPLETED
    assert.equal(isValidLifecycleTransition('CREATED', 'COMPLETED'), false);
    assert.throws(
      () => assertValidLifecycleTransition('CREATED', 'COMPLETED'),
      InvalidLifecycleTransitionError
    );

    // Cannot transition out of terminal state COMPLETED
    assert.equal(isValidLifecycleTransition('COMPLETED', 'RUNNING'), false);
    assert.throws(
      () => assertValidLifecycleTransition('COMPLETED', 'RUNNING'),
      InvalidLifecycleTransitionError
    );

    // Cannot transition out of terminal state FAILED
    assert.equal(isValidLifecycleTransition('FAILED', 'RUNNING'), false);
    assert.throws(
      () => assertValidLifecycleTransition('FAILED', 'RUNNING'),
      InvalidLifecycleTransitionError
    );

    // Cannot transition out of terminal state CANCELLED
    assert.equal(isValidLifecycleTransition('CANCELLED', 'QUEUED'), false);
    assert.throws(
      () => assertValidLifecycleTransition('CANCELLED', 'QUEUED'),
      InvalidLifecycleTransitionError
    );

    // Cannot transition out of terminal state UNKNOWN
    assert.equal(isValidLifecycleTransition('UNKNOWN', 'COMPLETED'), false);
    assert.throws(
      () => assertValidLifecycleTransition('UNKNOWN', 'COMPLETED'),
      InvalidLifecycleTransitionError
    );
  });

  it('SW-032: WAITING_AGENT_APPROVAL -> UNKNOWN is the only added edge; all prior edges are unchanged', () => {
    assert.equal(isValidLifecycleTransition('WAITING_AGENT_APPROVAL', 'UNKNOWN'), true);
    const expected: Record<string, string[]> = {
      CREATED: ['AWAITING_USER_APPROVAL', 'QUEUED', 'CANCELLED'],
      AWAITING_USER_APPROVAL: ['QUEUED', 'CANCELLED', 'FAILED'],
      QUEUED: ['STARTING', 'CANCEL_REQUESTED', 'CANCELLED'],
      STARTING: ['RUNNING', 'CANCEL_REQUESTED', 'FAILED', 'UNKNOWN'],
      RUNNING: ['WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED', 'COMPLETED', 'FAILED', 'UNKNOWN'],
      WAITING_AGENT_APPROVAL: ['RUNNING', 'CANCEL_REQUESTED', 'CANCELLED', 'FAILED', 'UNKNOWN'],
      CANCEL_REQUESTED: ['CANCELLED', 'COMPLETED', 'FAILED', 'UNKNOWN'],
      COMPLETED: [],
      FAILED: [],
      CANCELLED: [],
      UNKNOWN: [],
    };
    assert.equal(Object.keys(VALID_LIFECYCLE_TRANSITIONS).length, 11);
    for (const [from, tos] of Object.entries(expected)) {
      assert.deepEqual(
        [...VALID_LIFECYCLE_TRANSITIONS[from as RunLifecycleState]].sort(),
        [...tos].sort(),
        from
      );
    }
    // Restart recovery never reaches a runnable or successful state from an uncertain one.
    for (const from of ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED'] as const) {
      assert.equal(isValidLifecycleTransition(from, 'QUEUED'), false);
      assert.equal(isValidLifecycleTransition(from, 'UNKNOWN'), true);
    }
    // Terminal states stay immutable.
    for (const t of ['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN'] as const) {
      assert.equal(isTerminalLifecycleState(t), true);
      assert.equal(isValidLifecycleTransition(t, 'UNKNOWN'), false);
    }
  });

  it('9. UNKNOWN outcomes cannot be interpreted as successful completion', () => {
    const unknownState: RunLifecycleState = 'UNKNOWN';
    const completedState: RunLifecycleState = 'COMPLETED';
    const failedState: RunLifecycleState = 'FAILED';

    // Invariant: UNKNOWN is a terminal state
    assert.equal(isTerminalLifecycleState(unknownState), true);
    assert.equal(isTerminalLifecycleState(completedState), true);
    assert.equal(isTerminalLifecycleState(failedState), true);

    // Invariant: UNKNOWN is never equivalent to COMPLETED
    assert.notEqual(unknownState, completedState);

    // Helper evaluation: only COMPLETED is considered success
    const isSuccess = (state: RunLifecycleState): boolean => state === 'COMPLETED';
    assert.equal(isSuccess(completedState), true);
    assert.equal(isSuccess(unknownState), false);
    assert.equal(isSuccess(failedState), false);

    // Invariant: UNKNOWN cannot transition into COMPLETED
    assert.equal(isValidLifecycleTransition('UNKNOWN', 'COMPLETED'), false);
  });

  it('Cancellation intent racing with process completion is explicitly modeled', () => {
    // CANCEL_REQUESTED -> COMPLETED is permitted when process finished before cancellation signal was delivered
    assert.equal(isValidLifecycleTransition('CANCEL_REQUESTED', 'COMPLETED'), true);
    assert.doesNotThrow(() => assertValidLifecycleTransition('CANCEL_REQUESTED', 'COMPLETED'));

    // CANCEL_REQUESTED -> CANCELLED is the normal cancellation outcome
    assert.equal(isValidLifecycleTransition('CANCEL_REQUESTED', 'CANCELLED'), true);
  });

  it('Process outcome and implementation validation remain separate', () => {
    // Process outcome: CLI exited with 0
    const processOutcome = {
      runId: createRunId('run-555'),
      exitCode: 0,
      durationMs: 1500,
      outputSummary: 'Execution finished normally',
      completedAt: new Date().toISOString(),
    };

    // INVARIANT: An exit code of 0 does NOT prove implementation validation PASS.
    // It can be NEEDS_CORRECTION, BLOCKED, or NOT_VERIFIED.
    const outcomeWithNeedsCorrection = RunOutcomeRecordV1Schema.parse({
      schemaVersion: SCHEMA_VERSION_V1,
      runId: createRunId('run-555'),
      projectId: createProjectId('proj-alpha'),
      processOutcome,
      validationStatus: 'NEEDS_CORRECTION' as const,
      evidence: {
        artifactIds: [createArtifactId('art-001')],
        gitBaselineCommit: 'af5990f7783fb9d77f583a5e87fcf5c2436666b0',
        executedCommands: ['npm test'],
      },
      recordedAt: new Date().toISOString(),
    });

    assert.equal(outcomeWithNeedsCorrection.processOutcome.exitCode, 0);
    assert.equal(outcomeWithNeedsCorrection.validationStatus, 'NEEDS_CORRECTION');

    // Valid statuses must match the four allowed values
    assert.equal(ImplementationValidationStatusSchema.parse('PASS'), 'PASS');
    assert.equal(ImplementationValidationStatusSchema.parse('NEEDS_CORRECTION'), 'NEEDS_CORRECTION');
    assert.equal(ImplementationValidationStatusSchema.parse('BLOCKED'), 'BLOCKED');
    assert.equal(ImplementationValidationStatusSchema.parse('NOT_VERIFIED'), 'NOT_VERIFIED');

    // Invalid validation status fails schema validation
    assert.throws(() => ImplementationValidationStatusSchema.parse('SUCCESS'));
    assert.throws(() => ImplementationValidationStatusSchema.parse('PASSED'));
  });
});
