import { createHash } from 'node:crypto';
import {
  PluginDriver,
  AuthorizedInvocation,
  NormalizedResult,
  NormalizedResultSchema,
  NormalizedEvent,
  NormalizedEventV1Schema,
  CancelReceipt,
  CancelReceiptSchema,
  RunLifecycleRecordV1,
  RunLifecycleRecordV1Schema,
  RunLifecycleState,
  assertValidLifecycleTransition,
  isTerminalLifecycleState,
  ContractError,
  ContractErrorCode,
  RunId,
  BrowserRequestId,
  IdempotencyKey,
} from '@my-centcom/contracts';
import { isFixtureIssuedInvocation } from '../projects/fixtureAuthorization.js';

export interface CoordinatorDispatchResult {
  runId: RunId;
  result: NormalizedResult;
  events: NormalizedEvent[];
  lifecycleRecord: RunLifecycleRecordV1;
}

/**
 * Optional, test-scoped coordinator options (M04). Inert when omitted: normal M03 execution
 * moves QUEUED -> STARTING and launches the driver synchronously, exactly as before.
 */
export interface CoordinatorOptions {
  /**
   * Pauses an accepted operation in QUEUED, before driver.invoke, until the returned promise settles.
   * If the run was canceled while paused, the driver is never invoked.
   */
  beforeLaunch?: (context: { runId: RunId; requestId: BrowserRequestId }) => Promise<void>;
}

export interface M03Coordinator {
  /**
   * Resolves only for a COMPLETED run. FAILED / UNKNOWN / CANCELLED runs reject with a
   * ContractError (NATIVE_CLI_FAILURE / UNKNOWN_PROCESS_OUTCOME / CANCELLED) whose details carry lifecycleState.
   */
  dispatch(
    invocation: AuthorizedInvocation,
    requestId: BrowserRequestId
  ): Promise<CoordinatorDispatchResult>;
  /** In-memory, test-scoped cancellation (M04). Not a production process-tree termination. */
  cancel(runId: RunId, reason: string): Promise<CancelReceipt>;
  getRunRecord(runId: RunId): RunLifecycleRecordV1 | undefined;
  getRunResult(runId: RunId): NormalizedResult | undefined;
}

/**
 * Synchronous in-memory reservation for one logical operation.
 * Invariant: created before the first asynchronous boundary. In-memory only; this is NOT a
 * durable exactly-once guarantee (durable run-intent reservation is K06 / M05).
 */
export interface ReservedAttempt {
  requestId: BrowserRequestId;
  fingerprint: string;
  runId: RunId;
  promise: Promise<CoordinatorDispatchResult>;
}

interface RunState {
  invocation: AuthorizedInvocation;
  requestId: BrowserRequestId;
  state: RunLifecycleState;
  history: Array<{ state: RunLifecycleState; timestamp: string; reason?: string }>;
  cancellationRacingWithCompletion: boolean;
  /** True once driver.invoke has been called for this run. */
  launched: boolean;
  events: NormalizedEvent[];
  result?: NormalizedResult;
  cancelPromise?: Promise<CancelReceipt>;
  resolve: (value: CoordinatorDispatchResult) => void;
  reject: (error: ContractError) => void;
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map((key) => [key, canonicalize(record[key])])
    );
  }
  return value;
}

/**
 * Fingerprint of the logical operation. Deliberately excludes runId, grantId and timestamps,
 * which are minted per attempt.
 */
export function computeOperationFingerprint(
  invocation: AuthorizedInvocation,
  requestId: BrowserRequestId
): string {
  const canonical = JSON.stringify([
    invocation.projectId,
    invocation.pluginId,
    invocation.operationId,
    requestId,
    invocation.idempotencyKey,
    canonicalize(invocation.params),
  ]);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * In-memory execution coordinator (M03 skeleton, hardened in M04).
 * Enforces canonical lifecycle transitions, synchronous idempotency reservation,
 * truthful failure/unknown classification and in-memory cancellation.
 */
export function createInMemoryCoordinator(
  driver: PluginDriver,
  options: CoordinatorOptions = {}
): M03Coordinator {
  const reservations = new Map<IdempotencyKey, ReservedAttempt>();
  const requestKeys = new Map<BrowserRequestId, IdempotencyKey>();
  const runs = new Map<RunId, RunState>();

  function transition(run: RunState, to: RunLifecycleState, reason?: string): void {
    assertValidLifecycleTransition(run.state, to);
    run.state = to;
    run.history.push({
      state: to,
      timestamp: new Date().toISOString(),
      ...(reason !== undefined ? { reason } : {}),
    });
  }

  function buildRecord(run: RunState): RunLifecycleRecordV1 {
    return RunLifecycleRecordV1Schema.parse({
      schemaVersion: 1,
      runId: run.invocation.runId,
      projectId: run.invocation.projectId,
      pluginId: run.invocation.pluginId,
      operationId: run.invocation.operationId,
      idempotencyKey: run.invocation.idempotencyKey,
      currentState: run.state,
      history: run.history,
      cancellationRacingWithCompletion: run.cancellationRacingWithCompletion,
    });
  }

  function runError(
    run: RunState,
    errorCode: ContractErrorCode,
    message: string,
    details: Record<string, unknown>
  ): ContractError {
    return new ContractError({
      errorCode,
      message,
      correlationId: run.requestId,
      runId: run.invocation.runId,
      projectId: run.invocation.projectId,
      details: { lifecycleState: run.state, ...details },
    });
  }

  /** Moves a run to a terminal state exactly once and settles the shared reservation promise. */
  function settle(
    run: RunState,
    to: 'COMPLETED' | 'FAILED' | 'UNKNOWN' | 'CANCELLED',
    options: { reason?: string; phase?: string; errorCode?: ContractErrorCode; exitCode?: number } = {}
  ): void {
    if (isTerminalLifecycleState(run.state)) {
      return;
    }
    const racing = to === 'COMPLETED' && run.state === 'CANCEL_REQUESTED';
    transition(run, to, options.reason);
    if (racing) {
      run.cancellationRacingWithCompletion = true;
    }

    if (to === 'COMPLETED') {
      run.resolve({
        runId: run.invocation.runId,
        result: run.result as NormalizedResult,
        events: run.events,
        lifecycleRecord: buildRecord(run),
      });
      return;
    }

    const phase = options.phase ?? 'unspecified';
    if (to === 'UNKNOWN') {
      run.reject(
        runError(
          run,
          'UNKNOWN_PROCESS_OUTCOME',
          'Run outcome could not be established',
          { phase }
        )
      );
    } else if (to === 'CANCELLED') {
      // Distinct classification: a confirmed cancellation is neither a native CLI failure nor a transport fault.
      run.reject(
        runError(run, 'CANCELLED', 'Run was cancelled before completion', {
          phase,
          cancellation: { outcome: 'CANCELLED', preLaunch: !run.launched },
        })
      );
    } else {
      run.reject(
        runError(
          run,
          options.errorCode ?? 'NATIVE_CLI_FAILURE',
          'Run failed',
          {
            phase,
            ...(options.exitCode !== undefined ? { exitCode: options.exitCode } : {}),
          }
        )
      );
    }
  }

  /** Classifies a driver exception into FAILED (definite) or UNKNOWN (indeterminate). */
  function settleFromDriverError(run: RunState, err: unknown, phase: string): void {
    if (err instanceof ContractError) {
      if (err.errorCode === 'NATIVE_CLI_FAILURE') {
        settle(run, 'FAILED', { phase, reason: `driver reported definite failure during ${phase}` });
        return;
      }
      if (err.errorCode === 'TIMEOUT' && err.details?.processTerminated === true) {
        settle(run, 'FAILED', {
          phase,
          errorCode: 'TIMEOUT',
          reason: `driver reported timeout with confirmed termination during ${phase}`,
        });
        return;
      }
    }
    settle(run, 'UNKNOWN', { phase, reason: `indeterminate driver outcome during ${phase}` });
  }

  async function execute(run: RunState): Promise<void> {
    const invocation = run.invocation;
    try {
      try {
        run.launched = true;
        await driver.invoke(invocation);
      } catch (err) {
        settleFromDriverError(run, err, 'invoke');
        return;
      }
      if (isTerminalLifecycleState(run.state)) {
        return;
      }
      if (run.state === 'STARTING') {
        transition(run, 'RUNNING');
      }

      try {
        for await (const rawEvent of driver.observe(invocation.runId)) {
          const event = NormalizedEventV1Schema.parse(rawEvent);
          if (event.runId !== invocation.runId) {
            throw new Error('observed event belongs to a different run');
          }
          run.events.push(event);
          if (isTerminalLifecycleState(run.state)) {
            return;
          }
        }
      } catch (err) {
        settleFromDriverError(run, err, 'observe');
        return;
      }
      if (isTerminalLifecycleState(run.state)) {
        return;
      }

      let result: NormalizedResult;
      try {
        result = NormalizedResultSchema.parse(await driver.collect(invocation.runId));
        if (result.runId !== invocation.runId) {
          throw new Error('collected result belongs to a different run');
        }
      } catch (err) {
        settleFromDriverError(run, err, 'collect');
        return;
      }
      if (isTerminalLifecycleState(run.state)) {
        return;
      }

      run.result = result;
      if (result.exitCode !== 0 || run.events.some((e) => e.eventKind === 'run_failed')) {
        settle(run, 'FAILED', {
          phase: 'collect',
          exitCode: result.exitCode,
          reason: 'process reported unsuccessful result',
        });
        return;
      }
      settle(run, 'COMPLETED', { phase: 'collect' });
    } catch {
      // Defensive: any coordinator-internal fault leaves the outcome indeterminate, never COMPLETED.
      settle(run, 'UNKNOWN', { phase: 'coordinator', reason: 'coordinator internal fault' });
    }
  }

  /** Test-scoped pre-launch gate: the run stays QUEUED until the hook settles. */
  async function launchAfterHook(run: RunState): Promise<void> {
    try {
      await options.beforeLaunch!({ runId: run.invocation.runId, requestId: run.requestId });
    } catch {
      if (run.state === 'QUEUED') {
        transition(run, 'STARTING');
        settle(run, 'FAILED', {
          phase: 'pre-launch',
          errorCode: 'INTERNAL_ERROR',
          reason: 'pre-launch hook failed; driver was not invoked',
        });
      }
      return;
    }
    if (run.state !== 'QUEUED') {
      // Cancellation intent was recorded while pending: never launch.
      return;
    }
    transition(run, 'STARTING');
    await execute(run);
  }

  async function performCancel(run: RunState, reason: string): Promise<CancelReceipt> {
    let receipt: CancelReceipt;
    try {
      receipt = CancelReceiptSchema.parse(await driver.cancel(run.invocation.runId, reason));
      if (receipt.runId !== run.invocation.runId) {
        throw new Error('cancel receipt belongs to a different run');
      }
    } catch {
      settle(run, 'UNKNOWN', { phase: 'cancel', reason: 'driver cancel failed' });
      return CancelReceiptSchema.parse({
        runId: run.invocation.runId,
        cancelledAt: new Date().toISOString(),
        acknowledged: false,
        processTerminated: false,
        reason: 'Driver cancel failed; process termination not confirmed',
      });
    }

    if (receipt.acknowledged && receipt.processTerminated) {
      // No-op when completion already won the race (state is terminal).
      settle(run, 'CANCELLED', { phase: 'cancel', reason: receipt.reason });
    }
    // Unconfirmed termination: remain CANCEL_REQUESTED; never claim CANCELLED.
    return receipt;
  }

  return {
    dispatch(
      invocation: AuthorizedInvocation,
      requestId: BrowserRequestId
    ): Promise<CoordinatorDispatchResult> {
      // --- Synchronous section: no await before the reservation is recorded. ---
      if (!isFixtureIssuedInvocation(invocation)) {
        return Promise.reject(
          new ContractError({
            errorCode: 'UNAUTHORIZED_PROJECT_OR_OPERATION',
            message: 'Invocation was not issued by the project authorization authority',
            correlationId: requestId,
            projectId: invocation.projectId,
          })
        );
      }

      const fingerprint = computeOperationFingerprint(invocation, requestId);
      const existing = reservations.get(invocation.idempotencyKey);
      if (existing) {
        if (existing.requestId === requestId && existing.fingerprint === fingerprint) {
          // Identical logical operation: share pending or completed result, never re-invoke.
          return existing.promise;
        }
        return Promise.reject(
          new ContractError({
            errorCode: 'IDEMPOTENCY_CONFLICT',
            message: 'Idempotency key was already used for a different request or payload',
            correlationId: requestId,
            projectId: invocation.projectId,
            runId: existing.runId,
          })
        );
      }

      const existingKey = requestKeys.get(requestId);
      if (existingKey !== undefined && existingKey !== invocation.idempotencyKey) {
        return Promise.reject(
          new ContractError({
            errorCode: 'DUPLICATE_REQUEST',
            message: 'Request ID was already used with a different idempotency key',
            correlationId: requestId,
            projectId: invocation.projectId,
            runId: reservations.get(existingKey)?.runId,
          })
        );
      }

      let resolve!: RunState['resolve'];
      let reject!: RunState['reject'];
      const promise = new Promise<CoordinatorDispatchResult>((res, rej) => {
        resolve = res;
        reject = rej;
      });
      // Retries may await later; a failed reservation must never surface as an unhandled rejection.
      promise.catch(() => undefined);

      const run: RunState = {
        invocation,
        requestId,
        state: 'CREATED',
        history: [{ state: 'CREATED', timestamp: new Date().toISOString() }],
        cancellationRacingWithCompletion: false,
        launched: false,
        events: [],
        resolve,
        reject,
      };
      transition(run, 'QUEUED');
      if (!options.beforeLaunch) {
        transition(run, 'STARTING');
      }

      reservations.set(invocation.idempotencyKey, {
        requestId,
        fingerprint,
        runId: invocation.runId,
        promise,
      });
      requestKeys.set(requestId, invocation.idempotencyKey);
      runs.set(invocation.runId, run);

      if (options.beforeLaunch) {
        void launchAfterHook(run);
      } else {
        void execute(run);
      }
      return promise;
    },

    cancel(runId: RunId, reason: string): Promise<CancelReceipt> {
      const run = runs.get(runId);
      if (!run) {
        return Promise.reject(
          new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Cancellation target run does not exist',
            correlationId: String(runId),
            details: { reason: 'RUN_NOT_FOUND' },
          })
        );
      }
      if (typeof reason !== 'string' || reason.trim().length === 0) {
        return Promise.reject(
          new ContractError({
            errorCode: 'INVALID_PAYLOAD',
            message: 'Cancellation reason must be a non-empty string',
            correlationId: String(runId),
            runId,
          })
        );
      }
      if (run.cancelPromise) {
        // Repeated cancellation: single driver.cancel invocation.
        return run.cancelPromise;
      }
      if (isTerminalLifecycleState(run.state)) {
        return Promise.resolve(
          CancelReceiptSchema.parse({
            runId,
            cancelledAt: new Date().toISOString(),
            acknowledged: false,
            processTerminated: false,
            reason: `Run already terminal (${run.state}); no cancellation performed`,
          })
        );
      }

      const preLaunch = run.state === 'QUEUED' && !run.launched;
      transition(run, 'CANCEL_REQUESTED', reason);
      if (preLaunch) {
        // Pending dispatch that never reached driver.invoke: no process exists, so no driver
        // cancel is issued and termination is not claimed. Cancellation is nevertheless certain.
        const receipt = CancelReceiptSchema.parse({
          runId,
          cancelledAt: new Date().toISOString(),
          acknowledged: true,
          processTerminated: false,
          reason: `Canceled before launch; no process was started (${reason})`,
        });
        settle(run, 'CANCELLED', { phase: 'pre-launch', reason: receipt.reason });
        run.cancelPromise = Promise.resolve(receipt);
        return run.cancelPromise;
      }
      run.cancelPromise = performCancel(run, reason);
      return run.cancelPromise;
    },

    getRunRecord(runId: RunId): RunLifecycleRecordV1 | undefined {
      const run = runs.get(runId);
      return run ? buildRecord(run) : undefined;
    },

    getRunResult(runId: RunId): NormalizedResult | undefined {
      return runs.get(runId)?.result;
    },
  };
}
