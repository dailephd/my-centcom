import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ContractError,
  assertValidLifecycleTransition,
  InvalidLifecycleTransitionError,
  AuthorizedInvocationSchema,
  createRunId,
  createAuthorizationGrantId,
} from '@my-centcom/contracts';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import { ControlledDriver } from '../fixtures/m04ControlledDriver.mjs';

const TOKEN = 'm04-coordinator-token';

function request({ requestId, key, prompt = 'M04_PROMPT', payload } = {}) {
  return {
    schemaVersion: 1,
    requestId,
    authToken: TOKEN,
    action: 'DISPATCH_PROMPT',
    projectId: 'project.m03-fixture',
    pluginId: 'plugin.m03-fake',
    operationId: 'run-sentinel',
    payload: payload ?? { prompt },
    idempotencyKey: key,
  };
}

/** Mints an invocation through the real fixture authorizer (a fresh runId per call). */
function invocationFor(opts) {
  const req = request(opts);
  return { invocation: authorizeM03Fixture(req, TOKEN), requestId: req.requestId };
}

function setup() {
  const driver = new ControlledDriver();
  const coordinator = createInMemoryCoordinator(driver);
  return { driver, coordinator };
}

/** Lets already-queued microtasks and immediates run. */
const tick = () => new Promise((resolve) => setImmediate(resolve));

async function rejection(promise) {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  assert.fail('expected promise to reject');
}

describe('M04 Coordinator Contract Suite', () => {
  it('C01: two simultaneous identical requests invoke the driver once', async () => {
    const { driver, coordinator } = setup();
    driver.hold('invoke');
    const a = invocationFor({ requestId: 'req.c01', key: 'idem.c01' });
    const b = invocationFor({ requestId: 'req.c01', key: 'idem.c01' });
    assert.notEqual(a.invocation.runId, b.invocation.runId, 'authorizer mints distinct runIds');

    const p1 = coordinator.dispatch(a.invocation, a.requestId);
    const p2 = coordinator.dispatch(b.invocation, b.requestId);
    await driver.entered('invoke');
    driver.release('invoke');
    const [r1, r2] = await Promise.all([p1, p2]);

    assert.equal(driver.invokeCount, 1);
    assert.equal(r1.runId, a.invocation.runId);
    assert.equal(r2.runId, r1.runId);
    assert.equal(r1.lifecycleRecord.currentState, 'COMPLETED');
  });

  it('C02: identical retries during execution share one result', async () => {
    const { driver, coordinator } = setup();
    driver.hold('collect');
    const first = invocationFor({ requestId: 'req.c02', key: 'idem.c02' });
    const p1 = coordinator.dispatch(first.invocation, first.requestId);
    await driver.entered('collect');

    assert.equal(coordinator.getRunRecord(first.invocation.runId).currentState, 'RUNNING');

    const retries = [1, 2, 3].map(() => {
      const r = invocationFor({ requestId: 'req.c02', key: 'idem.c02' });
      return coordinator.dispatch(r.invocation, r.requestId);
    });
    driver.release('collect');
    const results = await Promise.all([p1, ...retries]);

    assert.equal(driver.invokeCount, 1);
    for (const r of results) {
      assert.equal(r.runId, first.invocation.runId);
      assert.equal(r.result.outputSummary, 'CTL:M04_PROMPT');
    }
  });

  it('C03: identical retries after completion reuse the original run identity', async () => {
    const { driver, coordinator } = setup();
    const first = invocationFor({ requestId: 'req.c03', key: 'idem.c03' });
    const r1 = await coordinator.dispatch(first.invocation, first.requestId);

    const retry = invocationFor({ requestId: 'req.c03', key: 'idem.c03' });
    const r2 = await coordinator.dispatch(retry.invocation, retry.requestId);

    assert.equal(driver.invokeCount, 1);
    assert.equal(r2.runId, r1.runId);
    assert.deepEqual(r2.result, r1.result);
    assert.equal(coordinator.getRunRecord(r1.runId).currentState, 'COMPLETED');
  });

  it('C03b: equivalent payloads with different object key ordering are the same logical operation', async () => {
    const { driver, coordinator } = setup();
    const a = invocationFor({
      requestId: 'req.c03b',
      key: 'idem.c03b',
      payload: { prompt: 'ORDER', meta: { a: 1, b: [{ y: 2, x: 1 }] } },
    });
    const b = invocationFor({
      requestId: 'req.c03b',
      key: 'idem.c03b',
      payload: { meta: { b: [{ x: 1, y: 2 }], a: 1 }, prompt: 'ORDER' },
    });
    const [r1, r2] = await Promise.all([
      coordinator.dispatch(a.invocation, a.requestId),
      coordinator.dispatch(b.invocation, b.requestId),
    ]);
    assert.equal(driver.invokeCount, 1);
    assert.equal(r1.runId, r2.runId);
  });

  it('C04: conflicting payload with the same idempotency key is denied without invoking the driver', async () => {
    const { driver, coordinator } = setup();
    driver.hold('invoke');
    const a = invocationFor({ requestId: 'req.c04a', key: 'idem.c04', prompt: 'FIRST' });
    const p1 = coordinator.dispatch(a.invocation, a.requestId);

    // Conflict while the first attempt is still outstanding (different request and same request ID).
    const sameRequest = invocationFor({ requestId: 'req.c04a', key: 'idem.c04', prompt: 'SECOND' });
    const otherRequest = invocationFor({ requestId: 'req.c04b', key: 'idem.c04', prompt: 'FIRST' });
    const e1 = await rejection(coordinator.dispatch(sameRequest.invocation, sameRequest.requestId));
    const e2 = await rejection(coordinator.dispatch(otherRequest.invocation, otherRequest.requestId));

    assert.ok(e1 instanceof ContractError);
    assert.equal(e1.errorCode, 'IDEMPOTENCY_CONFLICT');
    assert.equal(e1.runId, a.invocation.runId);
    assert.equal(e2.errorCode, 'IDEMPOTENCY_CONFLICT');

    driver.release('invoke');
    await p1;
    assert.equal(driver.invokeCount, 1);
  });

  it('C05: same request ID with a different idempotency key is denied', async () => {
    const { driver, coordinator } = setup();
    const a = invocationFor({ requestId: 'req.c05', key: 'idem.c05.one' });
    await coordinator.dispatch(a.invocation, a.requestId);
    const b = invocationFor({ requestId: 'req.c05', key: 'idem.c05.two' });
    const err = await rejection(coordinator.dispatch(b.invocation, b.requestId));

    assert.equal(err.errorCode, 'DUPLICATE_REQUEST');
    assert.equal(driver.invokeCount, 1);
  });

  it('C06: definite unsuccessful results become FAILED and never COMPLETED', async () => {
    // Non-zero exit code.
    {
      const { driver, coordinator } = setup();
      driver.script.exitCode = 7;
      const a = invocationFor({ requestId: 'req.c06a', key: 'idem.c06a' });
      const err = await rejection(coordinator.dispatch(a.invocation, a.requestId));
      assert.equal(err.errorCode, 'NATIVE_CLI_FAILURE');
      assert.equal(err.details.lifecycleState, 'FAILED');
      assert.equal(err.details.exitCode, 7);
      const record = coordinator.getRunRecord(a.invocation.runId);
      assert.equal(record.currentState, 'FAILED');
      assert.ok(!record.history.some((h) => h.state === 'COMPLETED'));
      assert.equal(coordinator.getRunResult(a.invocation.runId).exitCode, 7);
    }
    // Definite failure before process launch.
    {
      const { driver, coordinator } = setup();
      driver.script.invokeError = new ContractError({
        errorCode: 'NATIVE_CLI_FAILURE',
        message: 'executable missing SECRET_DRIVER_TEXT',
        correlationId: 'req.c06b',
      });
      const a = invocationFor({ requestId: 'req.c06b', key: 'idem.c06b' });
      const err = await rejection(coordinator.dispatch(a.invocation, a.requestId));
      assert.equal(err.errorCode, 'NATIVE_CLI_FAILURE');
      assert.ok(!err.message.includes('SECRET_DRIVER_TEXT'), 'driver text must not be forwarded');
      assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'FAILED');
      assert.equal(coordinator.getRunResult(a.invocation.runId), undefined, 'no manufactured result');
      assert.equal(driver.observeCount, 0);
    }
  });

  it('C07: uncertain launch becomes UNKNOWN and is not silently relaunched on retry', async () => {
    const { driver, coordinator } = setup();
    driver.script.invokeError = new Error('spawn outcome indeterminate');
    const a = invocationFor({ requestId: 'req.c07', key: 'idem.c07' });
    const err = await rejection(coordinator.dispatch(a.invocation, a.requestId));

    assert.equal(err.errorCode, 'UNKNOWN_PROCESS_OUTCOME');
    assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'UNKNOWN');

    driver.script.invokeError = undefined; // even if the driver would now succeed
    const retry = invocationFor({ requestId: 'req.c07', key: 'idem.c07' });
    const err2 = await rejection(coordinator.dispatch(retry.invocation, retry.requestId));
    assert.equal(err2.errorCode, 'UNKNOWN_PROCESS_OUTCOME');
    assert.equal(driver.invokeCount, 1, 'uncertain attempt must not relaunch');
  });

  it('C08: observation, collection and identity faults cannot produce silent COMPLETED', async () => {
    const cases = [
      ['observeError', new Error('stream lost')],
      ['collectError', new Error('collect lost')],
      ['foreignEventRunId', 'run.some-other-run'],
      ['foreignResultRunId', 'run.some-other-run'],
    ];
    let n = 0;
    for (const [field, value] of cases) {
      n++;
      const { driver, coordinator } = setup();
      driver.script[field] = value;
      const a = invocationFor({ requestId: `req.c08.${n}`, key: `idem.c08.${n}` });
      const err = await rejection(coordinator.dispatch(a.invocation, a.requestId));
      assert.equal(err.errorCode, 'UNKNOWN_PROCESS_OUTCOME', field);
      const record = coordinator.getRunRecord(a.invocation.runId);
      assert.equal(record.currentState, 'UNKNOWN', field);
      assert.ok(!record.history.some((h) => h.state === 'COMPLETED'), field);
      assert.equal(coordinator.getRunResult(a.invocation.runId), undefined, field);
    }
  });

  it('C09: confirmed cancellation becomes CANCELLED, is idempotent, and late completion is ignored', async () => {
    const { driver, coordinator } = setup();
    driver.hold('observe');
    const a = invocationFor({ requestId: 'req.c09', key: 'idem.c09' });
    const dispatched = coordinator.dispatch(a.invocation, a.requestId);
    await driver.entered('observe');

    const receipt = await coordinator.cancel(a.invocation.runId, 'user requested');
    assert.equal(receipt.acknowledged, true);
    assert.equal(receipt.processTerminated, true);
    const err = await rejection(dispatched);
    assert.equal(err.details.lifecycleState, 'CANCELLED');

    const record = coordinator.getRunRecord(a.invocation.runId);
    assert.equal(record.currentState, 'CANCELLED');
    const states = record.history.map((h) => h.state);
    assert.ok(states.indexOf('CANCEL_REQUESTED') < states.indexOf('CANCELLED'));
    assert.equal(record.cancellationRacingWithCompletion, false);

    // Repeated cancellation performs no further driver side effects.
    const again = await coordinator.cancel(a.invocation.runId, 'user requested again');
    assert.equal(driver.cancelCount, 1);
    assert.equal(again.processTerminated, true);

    // Late driver progress cannot resurrect a terminal run.
    driver.release('observe');
    await tick();
    await tick();
    assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'CANCELLED');

    // A missing run is an explicit failure.
    const missing = await rejection(coordinator.cancel(createRunId('run.does-not-exist'), 'x'));
    assert.equal(missing.errorCode, 'INVALID_PAYLOAD');
    assert.equal(missing.details.reason, 'RUN_NOT_FOUND');
  });

  it('C10: unconfirmed cancellation does not claim process termination', async () => {
    const { driver, coordinator } = setup();
    driver.script.cancel = { acknowledged: true, processTerminated: false };
    driver.hold('observe');
    const a = invocationFor({ requestId: 'req.c10', key: 'idem.c10' });
    const dispatched = coordinator.dispatch(a.invocation, a.requestId);
    await driver.entered('observe');

    const receipt = await coordinator.cancel(a.invocation.runId, 'try to stop');
    assert.equal(receipt.processTerminated, false);
    const record = coordinator.getRunRecord(a.invocation.runId);
    assert.equal(record.currentState, 'CANCEL_REQUESTED');
    assert.ok(!record.history.some((h) => h.state === 'CANCELLED'));

    // A failing cancel call is indeterminate, never CANCELLED.
    const other = setup();
    other.driver.script.cancelError = new Error('cancel exploded');
    other.driver.hold('observe');
    const b = invocationFor({ requestId: 'req.c10b', key: 'idem.c10b' });
    const dispatchedB = other.coordinator.dispatch(b.invocation, b.requestId);
    await other.driver.entered('observe');
    const receiptB = await other.coordinator.cancel(b.invocation.runId, 'stop');
    assert.equal(receiptB.acknowledged, false);
    assert.equal(receiptB.processTerminated, false);
    assert.equal(other.coordinator.getRunRecord(b.invocation.runId).currentState, 'UNKNOWN');
    assert.equal((await rejection(dispatchedB)).errorCode, 'UNKNOWN_PROCESS_OUTCOME');

    // The unconfirmed run later completes: completion is recorded as racing with cancellation.
    driver.release('observe');
    const completed = await dispatched;
    assert.equal(completed.lifecycleRecord.currentState, 'COMPLETED');
    assert.equal(completed.lifecycleRecord.cancellationRacingWithCompletion, true);
  });

  it('C11: cancellation racing with completion preserves the race indicator', async () => {
    const { driver, coordinator } = setup();
    driver.hold('collect');
    driver.hold('cancel');
    const a = invocationFor({ requestId: 'req.c11', key: 'idem.c11' });
    const dispatched = coordinator.dispatch(a.invocation, a.requestId);
    await driver.entered('collect');

    const cancelling = coordinator.cancel(a.invocation.runId, 'racing');
    await driver.entered('cancel');
    assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'CANCEL_REQUESTED');

    driver.release('collect'); // completion wins the race
    const completed = await dispatched;
    assert.equal(completed.lifecycleRecord.currentState, 'COMPLETED');
    assert.equal(completed.lifecycleRecord.cancellationRacingWithCompletion, true);

    driver.release('cancel'); // late confirmed termination must not overwrite COMPLETED
    const receipt = await cancelling;
    assert.equal(receipt.processTerminated, true);
    const record = coordinator.getRunRecord(a.invocation.runId);
    assert.equal(record.currentState, 'COMPLETED');
    assert.equal(record.cancellationRacingWithCompletion, true);
    assert.ok(!record.history.some((h) => h.state === 'CANCELLED'));
  });

  it('C12: invalid lifecycle transitions remain rejected and terminal runs are not restarted', async () => {
    assert.throws(() => assertValidLifecycleTransition('COMPLETED', 'RUNNING'), InvalidLifecycleTransitionError);
    assert.throws(() => assertValidLifecycleTransition('CANCELLED', 'STARTING'), InvalidLifecycleTransitionError);
    assert.throws(() => assertValidLifecycleTransition('UNKNOWN', 'COMPLETED'), InvalidLifecycleTransitionError);
    assert.throws(() => assertValidLifecycleTransition('FAILED', 'CANCELLED'), InvalidLifecycleTransitionError);

    const { driver, coordinator } = setup();
    const a = invocationFor({ requestId: 'req.c12', key: 'idem.c12' });
    await coordinator.dispatch(a.invocation, a.requestId);

    // Cancelling a terminal run performs no driver side effect and does not change state.
    const receipt = await coordinator.cancel(a.invocation.runId, 'too late');
    assert.equal(receipt.acknowledged, false);
    assert.equal(receipt.processTerminated, false);
    assert.equal(driver.cancelCount, 0);
    assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'COMPLETED');

    // Re-dispatching the terminal run's key does not restart it.
    const again = invocationFor({ requestId: 'req.c12', key: 'idem.c12' });
    await coordinator.dispatch(again.invocation, again.requestId);
    assert.equal(driver.invokeCount, 1);
  });

  it('C13: a structurally valid but forged invocation is not an authorization grant', async () => {
    const { driver, coordinator } = setup();
    const forged = AuthorizedInvocationSchema.parse({
      schemaVersion: 1,
      runId: createRunId('run.forged'),
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      authorizationGrantId: createAuthorizationGrantId('grant.forged'),
      idempotencyKey: 'idem.forged',
      params: { prompt: 'FORGED' },
      workingDirectory: process.cwd(),
      securityTier: 'PATH_CHECKS_ONLY',
      timeoutMs: 1000,
      createdAt: new Date().toISOString(),
    });
    const err = await rejection(coordinator.dispatch(forged, 'req.forged'));
    assert.equal(err.errorCode, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
    assert.equal(driver.invokeCount, 0);
  });

  describe('canceled pending dispatch (pre-launch hook)', () => {
    function pendingSetup() {
      const driver = new ControlledDriver();
      let release;
      const gate = new Promise((resolve) => { release = resolve; });
      const entered = [];
      const coordinator = createInMemoryCoordinator(driver, {
        beforeLaunch: async (context) => {
          entered.push(context);
          await gate;
        },
      });
      return { driver, coordinator, release, entered };
    }

    it('P01: CREATED -> QUEUED -> CANCEL_REQUESTED -> CANCELLED while pending; driver never invoked', async () => {
      const { driver, coordinator, release, entered } = pendingSetup();
      const a = invocationFor({ requestId: 'req.p01', key: 'idem.p01' });
      const dispatched = coordinator.dispatch(a.invocation, a.requestId);
      await tick();

      // Identity and idempotency key are reserved while the operation is still pending.
      assert.equal(entered.length, 1);
      assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'QUEUED');
      assert.equal(driver.invokeCount, 0);
      const conflicting = invocationFor({ requestId: 'req.p01.other', key: 'idem.p01' });
      const conflict = await rejection(coordinator.dispatch(conflicting.invocation, conflicting.requestId));
      assert.equal(conflict.errorCode, 'IDEMPOTENCY_CONFLICT');

      const receipt = await coordinator.cancel(a.invocation.runId, 'user canceled while pending');
      assert.equal(receipt.acknowledged, true);
      assert.equal(receipt.processTerminated, false, 'no process existed, so termination is not claimed');
      assert.match(receipt.reason, /before launch/);

      const err = await rejection(dispatched);
      assert.equal(err.errorCode, 'CANCELLED');
      assert.notEqual(err.errorCode, 'NATIVE_CLI_FAILURE');
      assert.equal(err.details.lifecycleState, 'CANCELLED');
      assert.equal(err.details.cancellation.preLaunch, true);

      const record = coordinator.getRunRecord(a.invocation.runId);
      assert.deepEqual(record.history.map((h) => h.state), ['CREATED', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
      assert.equal(record.currentState, 'CANCELLED');
      assert.equal(record.cancellationRacingWithCompletion, false);

      // Releasing the pause afterwards must not launch the canceled run.
      release();
      await tick();
      await tick();
      assert.equal(driver.invokeCount, 0);
      assert.equal(driver.cancelCount, 0, 'no driver cancel for a run that never launched');
      assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'CANCELLED');
    });

    it('P02: repeated cancellation creates no repeated side effects', async () => {
      const { driver, coordinator } = pendingSetup();
      const a = invocationFor({ requestId: 'req.p02', key: 'idem.p02' });
      const dispatched = coordinator.dispatch(a.invocation, a.requestId);
      await tick();

      const first = await coordinator.cancel(a.invocation.runId, 'first');
      const second = await coordinator.cancel(a.invocation.runId, 'second');
      const [third] = await Promise.all([coordinator.cancel(a.invocation.runId, 'third')]);
      await rejection(dispatched);

      assert.equal(second.cancelledAt, first.cancelledAt);
      assert.equal(third.cancelledAt, first.cancelledAt);
      const record = coordinator.getRunRecord(a.invocation.runId);
      assert.equal(record.history.filter((h) => h.state === 'CANCEL_REQUESTED').length, 1);
      assert.equal(record.history.filter((h) => h.state === 'CANCELLED').length, 1);
      assert.equal(driver.invokeCount, 0);
      assert.equal(driver.cancelCount, 0);
    });

    it('P03: an identical retry does not silently relaunch the canceled mutating operation', async () => {
      const { driver, coordinator, release } = pendingSetup();
      const a = invocationFor({ requestId: 'req.p03', key: 'idem.p03' });
      const dispatched = coordinator.dispatch(a.invocation, a.requestId);
      await tick();
      await coordinator.cancel(a.invocation.runId, 'user canceled');
      await rejection(dispatched);

      release();
      const retry = invocationFor({ requestId: 'req.p03', key: 'idem.p03' });
      const retryErr = await rejection(coordinator.dispatch(retry.invocation, retry.requestId));
      assert.equal(retryErr.errorCode, 'CANCELLED');
      assert.equal(retryErr.runId, a.invocation.runId, 'retry resolves to the original canceled run');
      await tick();
      assert.equal(driver.invokeCount, 0);
      assert.equal(coordinator.getRunRecord(retry.invocation.runId), undefined, 'retry created no new run');
    });

    it('P04: cancellation issued in the same tick the pause is released still wins deterministically', async () => {
      const { driver, coordinator, release } = pendingSetup();
      const a = invocationFor({ requestId: 'req.p04', key: 'idem.p04' });
      const dispatched = coordinator.dispatch(a.invocation, a.requestId);
      await tick();

      release();
      const receipt = await coordinator.cancel(a.invocation.runId, 'race at release');
      assert.equal(receipt.acknowledged, true);
      const err = await rejection(dispatched);
      assert.equal(err.errorCode, 'CANCELLED');
      await tick();
      await tick();
      assert.equal(driver.invokeCount, 0);
      assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'CANCELLED');
    });

    it('P05: cancellation after launch, racing with completion, remains COMPLETED with the race recorded', async () => {
      const { driver, coordinator, release } = pendingSetup();
      driver.hold('collect');
      driver.hold('cancel');
      const a = invocationFor({ requestId: 'req.p05', key: 'idem.p05' });
      const dispatched = coordinator.dispatch(a.invocation, a.requestId);
      await tick();
      release();
      await driver.entered('collect');
      assert.equal(driver.invokeCount, 1);

      const cancelling = coordinator.cancel(a.invocation.runId, 'late cancel');
      await driver.entered('cancel');
      driver.release('collect');
      const completed = await dispatched;
      assert.equal(completed.lifecycleRecord.currentState, 'COMPLETED');
      driver.release('cancel');
      await cancelling;

      const record = coordinator.getRunRecord(a.invocation.runId);
      assert.equal(record.currentState, 'COMPLETED');
      assert.equal(record.cancellationRacingWithCompletion, true);
    });

    it('P06: without a hook the coordinator is inert and launches synchronously as in M03', async () => {
      const { driver, coordinator } = setup();
      const a = invocationFor({ requestId: 'req.p06', key: 'idem.p06' });
      const dispatched = coordinator.dispatch(a.invocation, a.requestId);
      assert.equal(coordinator.getRunRecord(a.invocation.runId).currentState, 'STARTING');
      const r = await dispatched;
      assert.equal(r.lifecycleRecord.currentState, 'COMPLETED');
      assert.equal(driver.invokeCount, 1);
    });

    it('P07: a failing pre-launch hook fails the run without invoking the driver', async () => {
      const driver = new ControlledDriver();
      const coordinator = createInMemoryCoordinator(driver, {
        beforeLaunch: async () => {
          throw new Error('hook exploded');
        },
      });
      const a = invocationFor({ requestId: 'req.p07', key: 'idem.p07' });
      const err = await rejection(coordinator.dispatch(a.invocation, a.requestId));
      assert.equal(err.errorCode, 'INTERNAL_ERROR');
      assert.equal(err.details.lifecycleState, 'FAILED');
      assert.equal(driver.invokeCount, 0);
    });
  });
});
