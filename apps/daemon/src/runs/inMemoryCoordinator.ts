import {
  PluginDriver,
  AuthorizedInvocation,
  NormalizedResult,
  NormalizedEvent,
  RunLifecycleRecordV1,
  RunLifecycleRecordV1Schema,
  RunLifecycleState,
  assertValidLifecycleTransition,
  ContractError,
  RunId,
  BrowserRequestId,
  IdempotencyKey,
} from '@my-centcom/contracts';

export interface CoordinatorDispatchResult {
  runId: RunId;
  result: NormalizedResult;
  events: NormalizedEvent[];
  lifecycleRecord: RunLifecycleRecordV1;
}

export interface M03Coordinator {
  dispatch(
    invocation: AuthorizedInvocation,
    requestId: BrowserRequestId
  ): Promise<CoordinatorDispatchResult>;
  getRunRecord(runId: RunId): RunLifecycleRecordV1 | undefined;
  getRunResult(runId: RunId): NormalizedResult | undefined;
}

interface IdempotencyEntry {
  requestId: BrowserRequestId;
  invocation: AuthorizedInvocation;
  dispatchResult: CoordinatorDispatchResult;
}

/**
 * In-memory execution coordinator for M03 walking skeleton.
 * Enforces canonical lifecycle transitions and in-memory idempotency deduplication.
 */
export function createInMemoryCoordinator(
  driver: PluginDriver
): M03Coordinator {
  const idempotencyMap = new Map<IdempotencyKey, IdempotencyEntry>();
  const requestMap = new Map<BrowserRequestId, { idempotencyKey: IdempotencyKey; runId: RunId }>();
  const runsMap = new Map<RunId, CoordinatorDispatchResult>();

  return {
    async dispatch(
      invocation: AuthorizedInvocation,
      requestId: BrowserRequestId
    ): Promise<CoordinatorDispatchResult> {
      // 1. Check idempotency key duplication/conflict
      const existingIdem = idempotencyMap.get(invocation.idempotencyKey);
      if (existingIdem) {
        const sameRequest = existingIdem.requestId === requestId;
        const samePayload =
          JSON.stringify(existingIdem.invocation.params) ===
          JSON.stringify(invocation.params);

        if (sameRequest && samePayload) {
          // Exactly matching duplicate request with same idempotency key: do NOT execute driver twice!
          return existingIdem.dispatchResult;
        }

        // Conflicting payload or different request identity reusing key
        throw new ContractError({
          errorCode: 'IDEMPOTENCY_CONFLICT',
          message: `Idempotency key ${invocation.idempotencyKey} conflict: reused with different request or payload`,
          correlationId: requestId,
          projectId: invocation.projectId,
          runId: existingIdem.dispatchResult.runId,
        });
      }

      // 2. Check request ID reuse with different idempotency key
      const existingReq = requestMap.get(requestId);
      if (existingReq && existingReq.idempotencyKey !== invocation.idempotencyKey) {
        throw new ContractError({
          errorCode: 'DUPLICATE_REQUEST',
          message: `Request ID ${requestId} already used with different idempotency key`,
          correlationId: requestId,
          projectId: invocation.projectId,
          runId: existingReq.runId,
        });
      }

      // 3. Normal lifecycle execution path:
      // CREATED -> QUEUED -> STARTING -> RUNNING -> COMPLETED
      let currentState: RunLifecycleState = 'CREATED';
      const history: Array<{
        state: RunLifecycleState;
        timestamp: string;
        reason?: string;
      }> = [{ state: 'CREATED', timestamp: new Date().toISOString() }];

      // Transition to QUEUED
      assertValidLifecycleTransition(currentState, 'QUEUED');
      currentState = 'QUEUED';
      history.push({ state: 'QUEUED', timestamp: new Date().toISOString() });

      // Transition to STARTING
      assertValidLifecycleTransition(currentState, 'STARTING');
      currentState = 'STARTING';
      history.push({ state: 'STARTING', timestamp: new Date().toISOString() });

      // Invoke driver
      await driver.invoke(invocation);

      // Transition to RUNNING
      assertValidLifecycleTransition(currentState, 'RUNNING');
      currentState = 'RUNNING';
      history.push({ state: 'RUNNING', timestamp: new Date().toISOString() });

      // Observe events
      const events: NormalizedEvent[] = [];
      try {
        for await (const event of driver.observe(invocation.runId)) {
          events.push(event);
        }
      } catch {
        // Observe stream optional or completed
      }

      // Collect result
      const result = await driver.collect(invocation.runId);

      // Transition to COMPLETED
      assertValidLifecycleTransition(currentState, 'COMPLETED');
      currentState = 'COMPLETED';
      history.push({ state: 'COMPLETED', timestamp: new Date().toISOString() });

      const lifecycleRecord = RunLifecycleRecordV1Schema.parse({
        schemaVersion: 1,
        runId: invocation.runId,
        projectId: invocation.projectId,
        pluginId: invocation.pluginId,
        operationId: invocation.operationId,
        idempotencyKey: invocation.idempotencyKey,
        currentState: 'COMPLETED',
        history,
        cancellationRacingWithCompletion: false,
      });

      const dispatchResult: CoordinatorDispatchResult = {
        runId: invocation.runId,
        result,
        events,
        lifecycleRecord,
      };

      // Record in-memory deduplication state
      idempotencyMap.set(invocation.idempotencyKey, {
        requestId,
        invocation,
        dispatchResult,
      });
      requestMap.set(requestId, {
        idempotencyKey: invocation.idempotencyKey,
        runId: invocation.runId,
      });
      runsMap.set(invocation.runId, dispatchResult);

      return dispatchResult;
    },

    getRunRecord(runId: RunId): RunLifecycleRecordV1 | undefined {
      return runsMap.get(runId)?.lifecycleRecord;
    },

    getRunResult(runId: RunId): NormalizedResult | undefined {
      return runsMap.get(runId)?.result;
    },
  };
}
