import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA_VERSION_V1,
  LoopbackHttpResponseV1Schema,
  ContractErrorV1Schema,
  assertValidLifecycleTransition,
  InvalidLifecycleTransitionError,
} from '@my-centcom/contracts';
import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { FakePluginDriver } from '../../apps/daemon/dist/plugins/drivers/fakePluginDriver.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';

describe('M03 Fastify HTTP Contract & State Machine Suite', () => {
  let daemonServer;
  let driver;
  let coordinator;
  const fixtureToken = 'test-token-m03-valid';

  before(async () => {
    driver = new FakePluginDriver();
    coordinator = createInMemoryCoordinator(driver);
    daemonServer = await startM03Daemon(
      {
        driver,
        authorize: authorizeM03Fixture,
        coordinator,
        expectedToken: fixtureToken,
      },
      0
    );
  });

  after(async () => {
    if (daemonServer) {
      await daemonServer.close();
    }
  });

  it('1. GET /health returns valid status', async () => {
    const res = await fetch(`${daemonServer.url}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
    assert.equal(body.schemaVersion, 1);
  });

  it('2. Valid schema version 1 request executes and returns LoopbackHttpResponseV1', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-test-001',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-test-001',
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });

    assert.equal(res.status, 200);
    const body = await res.json();
    const validated = LoopbackHttpResponseV1Schema.safeParse(body);
    assert.ok(validated.success, `Response should conform to LoopbackHttpResponseV1: ${validated.error?.message}`);
    assert.equal(body.requestId, 'req.m03-test-001');
    assert.equal(body.data.outputSummary, 'FAKE_OK:M03_SENTINEL_ALPHA');
    assert.equal(driver.invocationCount, startCount + 1);
  });

  it('3. Missing required dispatch fields fails with 400 and does not invoke driver', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-test-missing-fields',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      // missing pluginId, operationId, idempotencyKey
      payload: {},
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });

    assert.equal(res.status, 400);
    const body = await res.json();
    const contractErr = ContractErrorV1Schema.safeParse(body.error || body);
    assert.ok(contractErr.success);
    assert.equal(body.errorCode, 'INVALID_PAYLOAD');
    assert.equal(driver.invocationCount, startCount, 'Driver must not execute on missing fields');
  });

  it('4. Unsupported schema version fails with 400 UNSUPPORTED_PROTOCOL_VERSION', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 99, // unsupported
      requestId: 'req.m03-test-bad-version',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-test-bad-version',
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });

    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.errorCode, 'UNSUPPORTED_PROTOCOL_VERSION');
    assert.equal(driver.invocationCount, startCount, 'Driver must not execute on invalid version');
  });

  it('5. Invalid authorization token fails with 401 MISSING_OR_INVALID_AUTHORIZATION', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-test-bad-token',
      authToken: 'wrong-token-invalid',
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-test-bad-token',
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });

    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.errorCode, 'MISSING_OR_INVALID_AUTHORIZATION');
    assert.equal(driver.invocationCount, startCount, 'Driver must not execute on invalid token');
  });

  it('6. Unauthorized project ID fails with 403 UNAUTHORIZED_PROJECT_OR_OPERATION', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-test-bad-project',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.unauthorized-other',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-test-bad-project',
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });

    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.errorCode, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
    assert.equal(driver.invocationCount, startCount, 'Driver must not execute on unauthorized project');
  });

  it('7. Unauthorized operation ID fails with 403 UNAUTHORIZED_PROJECT_OR_OPERATION', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-test-bad-op',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'arbitrary-unauthorized-op',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-test-bad-op',
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });

    assert.equal(res.status, 403);
    const body = await res.json();
    assert.equal(body.errorCode, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
    assert.equal(driver.invocationCount, startCount, 'Driver must not execute on unauthorized operation');
  });

  it('8. Duplicate request with identical idempotency key returns cached result without driver re-execution', async () => {
    const startCount = driver.invocationCount;
    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-test-dedup-001',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-dedup-001',
    };

    // First call
    const res1 = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });
    assert.equal(res1.status, 200);
    const body1 = await res1.json();
    assert.equal(driver.invocationCount, startCount + 1);

    // Duplicate call with exact same request and key
    const res2 = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });
    assert.equal(res2.status, 200);
    const body2 = await res2.json();
    assert.equal(body2.data.runId, body1.data.runId);
    assert.equal(driver.invocationCount, startCount + 1, 'Driver must not execute twice for duplicate request');
  });

  it('9. Idempotency key conflict (different payload or request) fails with 409 IDEMPOTENCY_CONFLICT', async () => {
    const startCount = driver.invocationCount;
    const reqBody1 = {
      schemaVersion: 1,
      requestId: 'req.m03-test-conflict-alpha',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'FIRST_PROMPT' },
      idempotencyKey: 'idem.m03-conflict-reused',
    };

    const res1 = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody1),
    });
    assert.equal(res1.status, 200);
    assert.equal(driver.invocationCount, startCount + 1);

    // Reusing the same key with different payload
    const reqBody2 = {
      schemaVersion: 1,
      requestId: 'req.m03-test-conflict-beta',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'DIFFERENT_CONFLICTING_PROMPT' },
      idempotencyKey: 'idem.m03-conflict-reused',
    };

    const res2 = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody2),
    });
    assert.equal(res2.status, 409);
    const body2 = await res2.json();
    assert.equal(body2.errorCode, 'IDEMPOTENCY_CONFLICT');
    assert.equal(driver.invocationCount, startCount + 1, 'Driver must not execute on idempotency conflict');
  });

  it('10. Reusing request ID with different idempotency key fails with 409 DUPLICATE_REQUEST', async () => {
    const startCount = driver.invocationCount;
    const reqBody1 = {
      schemaVersion: 1,
      requestId: 'req.m03-reused-req-id',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-first-key',
    };

    const res1 = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody1),
    });
    assert.equal(res1.status, 200);
    assert.equal(driver.invocationCount, startCount + 1);

    const reqBody2 = {
      schemaVersion: 1,
      requestId: 'req.m03-reused-req-id',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-different-second-key',
    };

    const res2 = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody2),
    });
    assert.equal(res2.status, 409);
    const body2 = await res2.json();
    assert.equal(body2.errorCode, 'DUPLICATE_REQUEST');
    assert.equal(driver.invocationCount, startCount + 1);
  });

  it('11. Driver produces valid normalized events and results', async () => {
    const report = await driver.probe();
    assert.equal(report.installed, true);
    assert.equal(report.pluginId, 'plugin.m03-fake');

    const reqBody = {
      schemaVersion: 1,
      requestId: 'req.m03-events-check',
      authToken: fixtureToken,
      action: 'DISPATCH_PROMPT',
      projectId: 'project.m03-fixture',
      pluginId: 'plugin.m03-fake',
      operationId: 'run-sentinel',
      payload: { prompt: 'M03_SENTINEL_ALPHA' },
      idempotencyKey: 'idem.m03-events-check',
    };

    const res = await fetch(`${daemonServer.url}/v1/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.data.events));
    assert.ok(body.data.events.length >= 3);
    assert.equal(body.data.events[0].eventKind, 'run_started');
    assert.equal(body.data.events[1].eventKind, 'stdout_chunk');
    assert.equal(body.data.events[2].eventKind, 'run_completed');
    assert.equal(body.data.result.exitCode, 0);
    assert.equal(body.data.result.outputSummary, 'FAKE_OK:M03_SENTINEL_ALPHA');
  });

  it('12. Invalid lifecycle transitions are rejected by validator', () => {
    assert.throws(
      () => assertValidLifecycleTransition('CREATED', 'COMPLETED'),
      InvalidLifecycleTransitionError
    );
    assert.throws(
      () => assertValidLifecycleTransition('COMPLETED', 'RUNNING'),
      InvalidLifecycleTransitionError
    );
    assert.throws(
      () => assertValidLifecycleTransition('FAILED', 'STARTING'),
      InvalidLifecycleTransitionError
    );
  });
});
