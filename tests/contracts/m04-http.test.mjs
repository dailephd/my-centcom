import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  ContractError,
  ContractErrorV1Schema,
  LoopbackHttpResponseV1Schema,
  NormalizedResultSchema,
  NormalizedEventV1Schema,
  RunLifecycleRecordV1Schema,
} from '@my-centcom/contracts';
import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import { ControlledDriver } from '../fixtures/m04ControlledDriver.mjs';

const TOKEN = 'm04-http-token-valid';
const PROJECT = 'project.m03-fixture';

function goodBody(overrides = {}) {
  return {
    schemaVersion: 1,
    requestId: 'req.h-default',
    authToken: TOKEN,
    action: 'DISPATCH_PROMPT',
    projectId: PROJECT,
    pluginId: 'plugin.m03-fake',
    operationId: 'run-sentinel',
    payload: { prompt: 'M04_HTTP_PROMPT' },
    idempotencyKey: 'idem.h-default',
    ...overrides,
  };
}

/** Raw HTTP POST so tests control headers (including Origin) and body bytes exactly. */
function post(server, body, { headers = {}, raw = false, path = '/v1/dispatch', method = 'POST' } = {}) {
  return new Promise((resolve, reject) => {
    const payload = raw ? body : JSON.stringify(body);
    const url = new URL(server.url);
    const req = http.request(
      {
        host: url.hostname,
        port: url.port,
        path,
        method,
        headers: { 'content-type': 'application/json', ...headers },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json;
          try {
            json = JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

const seenRunIds = new WeakMap();
function coordinatorRunId(coordinator) {
  return seenRunIds.get(coordinator)?.at(-1);
}

async function withDaemon(options, fn) {
  const driver = options.driver ?? new ControlledDriver();
  const coordinator = options.coordinator ?? createInMemoryCoordinator(driver);
  const observed = [];
  const server = await startM03Daemon(
    {
      driver,
      authorize: (req, token) => {
        const invocation = authorizeM03Fixture(req, token);
        const list = seenRunIds.get(coordinator) ?? [];
        list.push(invocation.runId);
        seenRunIds.set(coordinator, list);
        return invocation;
      },
      coordinator,
      expectedToken: TOKEN,
      allowedOrigins: options.allowedOrigins,
      requestObserver: (o) => observed.push(o),
    },
    0
  );
  try {
    return await fn({ server, driver, coordinator, observed });
  } finally {
    await server.close();
  }
}

function assertErrorEnvelope(res, status, errorCode, requestId) {
  assert.equal(res.status, status, res.text);
  const envelope = LoopbackHttpResponseV1Schema.safeParse(res.json);
  assert.ok(envelope.success, `valid LoopbackHttpResponseV1 envelope: ${envelope.error?.message}`);
  const error = ContractErrorV1Schema.safeParse(res.json.error);
  assert.ok(error.success, 'envelope carries a valid ContractErrorV1');
  assert.equal(res.json.statusCode, status);
  assert.equal(res.json.error.errorCode, errorCode);
  assert.equal(res.json.errorCode, errorCode);
  assert.equal(res.json.data, undefined, 'error envelope must not carry success data');
  if (requestId !== undefined) {
    assert.equal(res.json.requestId, requestId);
    assert.equal(res.json.error.correlationId, requestId);
  }
}

const tick = (ms = 40) => new Promise((resolve) => setTimeout(resolve, ms));

describe('M04 Fastify HTTP Contract Suite', () => {
  it('H00: INTERNAL_ERROR is part of the shared error enum', () => {
    const parsed = ContractErrorV1Schema.safeParse({
      schemaVersion: 1,
      errorCode: 'INTERNAL_ERROR',
      message: 'Internal server error',
      correlationId: 'req.x',
      timestamp: new Date().toISOString(),
    });
    assert.ok(parsed.success);
  });

  it('H01: unsupported schema versions are rejected with 400 before authorization or driver', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      for (const version of [0, 2, 99, '1', null]) {
        const res = await post(server, goodBody({ requestId: `req.h01.${String(version)}`, schemaVersion: version }));
        assertErrorEnvelope(res, 400, 'UNSUPPORTED_PROTOCOL_VERSION', `req.h01.${String(version)}`);
      }
      const missing = goodBody({ requestId: 'req.h01.missing' });
      delete missing.schemaVersion;
      assertErrorEnvelope(await post(server, missing), 400, 'UNSUPPORTED_PROTOCOL_VERSION');
      assert.equal(driver.invokeCount, 0);
    });
  });

  it('H02: malformed operation payloads are rejected with 400 INVALID_PAYLOAD', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      const bad = [
        goodBody({ requestId: 'req.h02.a', payload: 'not-an-object' }),
        goodBody({ requestId: 'req.h02.b', payload: ['array'] }),
        goodBody({ requestId: 'req.h02.c', payload: {} }),
        goodBody({ requestId: 'req.h02.d', payload: { prompt: '   ' } }),
        goodBody({ requestId: 'req.h02.e', payload: { prompt: 42 } }),
        goodBody({ requestId: 'req.h02.f', idempotencyKey: undefined }),
        goodBody({ requestId: 'req.h02.g', pluginId: undefined }),
        goodBody({ requestId: 'req.h02.h', operationId: undefined }),
        goodBody({ requestId: 'req.h02.i', action: 'NOT_AN_ACTION' }),
        goodBody({ requestId: 'req.h02.j', projectId: '' }),
      ];
      for (const body of bad) {
        assertErrorEnvelope(await post(server, body), 400, 'INVALID_PAYLOAD', body.requestId);
      }
      // Non-JSON and non-object bodies still produce a contract envelope.
      assertErrorEnvelope(await post(server, '{not json', { raw: true }), 400, 'INVALID_PAYLOAD');
      assertErrorEnvelope(await post(server, '[1,2]', { raw: true }), 400, 'INVALID_PAYLOAD');
      assertErrorEnvelope(await post(server, '"str"', { raw: true }), 400, 'INVALID_PAYLOAD');
      assert.equal(driver.invokeCount, 0);
    });
  });

  it('H03: missing or invalid authorization yields 401', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      const noToken = goodBody({ requestId: 'req.h03.a' });
      delete noToken.authToken;
      assertErrorEnvelope(await post(server, noToken), 401, 'MISSING_OR_INVALID_AUTHORIZATION', 'req.h03.a');
      assertErrorEnvelope(
        await post(server, goodBody({ requestId: 'req.h03.b', authToken: '' })),
        401,
        'MISSING_OR_INVALID_AUTHORIZATION'
      );
      assertErrorEnvelope(
        await post(server, goodBody({ requestId: 'req.h03.c', authToken: 'wrong' })),
        401,
        'MISSING_OR_INVALID_AUTHORIZATION'
      );
      assertErrorEnvelope(
        await post(server, goodBody({ requestId: 'req.h03.d', authToken: TOKEN + 'x' })),
        401,
        'MISSING_OR_INVALID_AUTHORIZATION'
      );
      assert.equal(driver.invokeCount, 0);
    });
  });

  it('H04: unauthorized project, plugin, operation and action yield 403', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      const cases = [
        goodBody({ requestId: 'req.h04.a', projectId: 'project.other' }),
        goodBody({ requestId: 'req.h04.b', pluginId: 'plugin.other' }),
        goodBody({ requestId: 'req.h04.c', operationId: 'other-operation' }),
        goodBody({ requestId: 'req.h04.d', action: 'QUERY_STATUS' }),
        goodBody({ requestId: 'req.h04.e', action: 'CANCEL_RUN' }),
      ];
      for (const body of cases) {
        assertErrorEnvelope(await post(server, body), 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION', body.requestId);
      }
      assert.equal(driver.invokeCount, 0);
    });
  });

  it('H05: untrusted browser Origin is rejected; extension origin handling is exact when configured', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      for (const origin of ['http://evil.example', 'https://chatgpt.com', 'null', 'http://127.0.0.1:1']) {
        const res = await post(server, goodBody({ requestId: 'req.h05' }), { headers: { origin } });
        assertErrorEnvelope(res, 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
        assert.equal(res.json.error.details.reason, 'UNTRUSTED_ORIGIN');
        assert.equal(res.headers['access-control-allow-origin'], undefined, 'no permissive CORS');
      }
      assert.equal(driver.invokeCount, 0);

      // No Origin header (ordinary local client) is not rejected by the origin gate; token still decides.
      const noOrigin = await post(server, goodBody({ requestId: 'req.h05.none', idempotencyKey: 'idem.h05.none' }));
      assert.equal(noOrigin.status, 200);

      // Preflight is not answered permissively.
      const preflight = await post(server, undefined, {
        method: 'OPTIONS',
        headers: { origin: 'http://evil.example', 'access-control-request-method': 'POST' },
      });
      assert.ok(preflight.status >= 400);
      assert.equal(preflight.headers['access-control-allow-origin'], undefined);
    });

    await withDaemon({ allowedOrigins: ['chrome-extension://aaaaaaaa'] }, async ({ server, driver }) => {
      const wrongExt = await post(server, goodBody({ requestId: 'req.h05.b' }), {
        headers: { origin: 'chrome-extension://bbbbbbbb' },
      });
      assertErrorEnvelope(wrongExt, 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
      assert.equal(driver.invokeCount, 0);

      const rightExt = await post(server, goodBody({ requestId: 'req.h05.c', idempotencyKey: 'idem.h05.c' }), {
        headers: { origin: 'chrome-extension://aaaaaaaa' },
      });
      assert.equal(rightExt.status, 200);
      assert.equal(driver.invokeCount, 1);
    });
  });

  it('H06: duplicate concurrent requests through real Fastify routing invoke the driver once', async () => {
    await withDaemon({}, async ({ server, driver, observed }) => {
      driver.hold('invoke');
      const body = goodBody({ requestId: 'req.h06', idempotencyKey: 'idem.h06' });
      const first = post(server, body);
      await driver.entered('invoke');
      const second = post(server, body);
      const third = post(server, body);
      for (let i = 0; i < 100 && observed.filter((o) => o.url === '/v1/dispatch').length < 3; i++) {
        await tick(10);
      }
      await tick(50); // let the duplicate handlers reach the coordinator
      driver.release('invoke');
      const results = await Promise.all([first, second, third]);

      assert.equal(driver.invokeCount, 1);
      for (const r of results) {
        assert.equal(r.status, 200, r.text);
      }
      assert.equal(results[1].json.data.runId, results[0].json.data.runId);
      assert.equal(results[2].json.data.runId, results[0].json.data.runId);
    });
  });

  it('H07: idempotency conflict during an outstanding request is rejected with 409', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      driver.hold('invoke');
      const first = post(server, goodBody({ requestId: 'req.h07.a', idempotencyKey: 'idem.h07' }));
      await driver.entered('invoke');

      const conflict = await post(
        server,
        goodBody({ requestId: 'req.h07.a', idempotencyKey: 'idem.h07', payload: { prompt: 'DIFFERENT' } })
      );
      assertErrorEnvelope(conflict, 409, 'IDEMPOTENCY_CONFLICT', 'req.h07.a');

      const reusedRequest = await post(
        server,
        goodBody({ requestId: 'req.h07.a', idempotencyKey: 'idem.h07.other' })
      );
      assertErrorEnvelope(reusedRequest, 409, 'DUPLICATE_REQUEST', 'req.h07.a');

      driver.release('invoke');
      assert.equal((await first).status, 200);
      assert.equal(driver.invokeCount, 1);
    });
  });

  it('H08: driver failures are classified as 502 / 504 and never as success', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      driver.script.exitCode = 3;
      const nonZero = await post(server, goodBody({ requestId: 'req.h08.a', idempotencyKey: 'idem.h08.a' }));
      assertErrorEnvelope(nonZero, 502, 'NATIVE_CLI_FAILURE', 'req.h08.a');
      assert.equal(nonZero.json.error.details.lifecycleState, 'FAILED');
      assert.equal(nonZero.json.error.details.exitCode, 3);
      driver.script.exitCode = 0;

      driver.script.invokeError = new ContractError({
        errorCode: 'NATIVE_CLI_FAILURE',
        message: 'missing executable',
        correlationId: 'req.h08.b',
      });
      const preLaunch = await post(server, goodBody({ requestId: 'req.h08.b', idempotencyKey: 'idem.h08.b' }));
      assertErrorEnvelope(preLaunch, 502, 'NATIVE_CLI_FAILURE', 'req.h08.b');

      driver.script.invokeError = new ContractError({
        errorCode: 'TIMEOUT',
        message: 'timed out',
        correlationId: 'req.h08.c',
        details: { processTerminated: true },
      });
      const timedOut = await post(server, goodBody({ requestId: 'req.h08.c', idempotencyKey: 'idem.h08.c' }));
      assertErrorEnvelope(timedOut, 504, 'TIMEOUT', 'req.h08.c');
    });
  });

  it('H09: uncertain outcomes are classified as 503 UNKNOWN_PROCESS_OUTCOME', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      driver.script.observeError = new Error('observation lost');
      const res = await post(server, goodBody({ requestId: 'req.h09', idempotencyKey: 'idem.h09' }));
      assertErrorEnvelope(res, 503, 'UNKNOWN_PROCESS_OUTCOME', 'req.h09');
      assert.equal(res.json.error.details.lifecycleState, 'UNKNOWN');

      // An identical retry returns the same uncertain outcome without relaunching.
      driver.script.observeError = undefined;
      const retry = await post(server, goodBody({ requestId: 'req.h09', idempotencyKey: 'idem.h09' }));
      assertErrorEnvelope(retry, 503, 'UNKNOWN_PROCESS_OUTCOME', 'req.h09');
      assert.equal(driver.invokeCount, 1);
    });
  });

  it('H10: request, run and event identities are consistent in the success response', async () => {
    await withDaemon({}, async ({ server }) => {
      const res = await post(server, goodBody({ requestId: 'req.h10', idempotencyKey: 'idem.h10' }));
      assert.equal(res.status, 200, res.text);
      assert.ok(LoopbackHttpResponseV1Schema.safeParse(res.json).success);
      assert.equal(res.json.requestId, 'req.h10');
      assert.equal(res.json.statusCode, 200);
      assert.equal(res.json.error, undefined);

      const data = res.json.data;
      const result = NormalizedResultSchema.parse(data.result);
      const record = RunLifecycleRecordV1Schema.parse(data.lifecycleRecord);
      assert.equal(result.runId, data.runId);
      assert.equal(record.runId, data.runId);
      assert.equal(record.idempotencyKey, 'idem.h10');
      assert.equal(record.currentState, 'COMPLETED');
      assert.equal(data.status, 'COMPLETED');
      assert.equal(result.exitCode, 0);
      assert.equal(data.outputSummary, result.outputSummary);
      assert.ok(data.events.length >= 1);
      for (const event of data.events) {
        assert.equal(NormalizedEventV1Schema.parse(event).runId, data.runId);
      }
    });
  });

  it('H11: rejected requests never invoke the driver', async () => {
    await withDaemon({}, async ({ server, driver }) => {
      const attempts = [
        post(server, goodBody({ requestId: 'req.h11.a', schemaVersion: 7 })),
        post(server, goodBody({ requestId: 'req.h11.b', payload: { prompt: '' } })),
        post(server, goodBody({ requestId: 'req.h11.c', authToken: 'nope' })),
        post(server, goodBody({ requestId: 'req.h11.d', projectId: 'project.x' })),
        post(server, goodBody({ requestId: 'req.h11.e' }), { headers: { origin: 'http://evil.example' } }),
        post(server, '{broken', { raw: true }),
        post(server, 'prompt=x', { raw: true, headers: { 'content-type': 'text/plain' } }),
      ];
      const results = await Promise.all(attempts);
      for (const r of results) {
        assert.ok(r.status >= 400 && r.status < 500, `expected 4xx, got ${r.status}`);
        assert.ok(r.json?.error, 'contract envelope expected');
      }
      assert.equal(driver.invokeCount, 0);
      assert.equal(driver.observeCount, 0);
      assert.equal(driver.collectCount, 0);
    });
  });

  it('H12: server errors do not expose stack traces, driver text or credentials', async () => {
    // Coordinator that throws a leaky internal error.
    const leakyCoordinator = {
      dispatch: async () => {
        throw new Error(`SECRET_INTERNAL_DETAIL C:\\Users\\private\\file.ts token=${TOKEN}`);
      },
      cancel: async () => {
        throw new Error('unused');
      },
      getRunRecord: () => undefined,
      getRunResult: () => undefined,
    };
    await withDaemon({ coordinator: leakyCoordinator }, async ({ server }) => {
      const res = await post(server, goodBody({ requestId: 'req.h12.a' }));
      assertErrorEnvelope(res, 500, 'INTERNAL_ERROR', 'req.h12.a');
      for (const needle of ['SECRET_INTERNAL_DETAIL', 'C:\\\\Users', TOKEN, 'at Object', 'stack', '.ts:']) {
        assert.ok(!res.text.includes(needle), `response must not contain ${needle}`);
      }
    });

    // Driver exception text must not reach the browser either.
    await withDaemon({}, async ({ server, driver }) => {
      driver.script.invokeError = new Error(`SECRET_DRIVER_DETAIL token=${TOKEN}`);
      const res = await post(server, goodBody({ requestId: 'req.h12.b', idempotencyKey: 'idem.h12.b' }));
      assertErrorEnvelope(res, 503, 'UNKNOWN_PROCESS_OUTCOME', 'req.h12.b');
      assert.ok(!res.text.includes('SECRET_DRIVER_DETAIL'));
      assert.ok(!res.text.includes(TOKEN));

      // Credentials are never echoed in validation failures either.
      const invalid = await post(server, goodBody({ requestId: 'req.h12.c', payload: 'x', authToken: TOKEN }));
      assertErrorEnvelope(invalid, 400, 'INVALID_PAYLOAD', 'req.h12.c');
      assert.ok(!invalid.text.includes(TOKEN));
    });
  });

  it('H05b: Origin policy fails closed by default; only exact configured origins are accepted', async () => {
    const ext = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
    const origins = [ext, 'chrome-extension://zzzz', 'https://chatgpt.com', 'null', 'http://localhost:3000'];

    // Absent and empty configuration reject EVERY present Origin, including an extension origin.
    for (const allowedOrigins of [undefined, []]) {
      await withDaemon({ allowedOrigins }, async ({ server, driver }) => {
        for (const [i, origin] of origins.entries()) {
          const res = await post(server, goodBody({ requestId: 'req.h05b.' + i }), { headers: { origin } });
          assertErrorEnvelope(res, 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
          assert.equal(res.json.error.details.reason, 'UNTRUSTED_ORIGIN');
        }
        assert.equal(driver.invokeCount, 0, 'rejected before any dispatch effect');
        // A missing Origin is not proof of trust: the token still decides.
        const noOriginBadToken = await post(server, goodBody({ requestId: 'req.h05b.nt', authToken: 'nope' }));
        assertErrorEnvelope(noOriginBadToken, 401, 'MISSING_OR_INVALID_AUTHORIZATION');
        assert.equal(driver.invokeCount, 0);
      });
    }

    // Exact match only: a prefix or wildcard is never authorization.
    for (const configured of [['chrome-extension://'], ['chrome-extension://*'], ['*']]) {
      await withDaemon({ allowedOrigins: configured }, async ({ server, driver }) => {
        const res = await post(server, goodBody({ requestId: 'req.h05b.w' }), { headers: { origin: ext } });
        assertErrorEnvelope(res, 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
        assert.equal(driver.invokeCount, 0);
      });
    }

    // Read-only requests face the same gate.
    await withDaemon({}, async ({ server }) => {
      const res = await post(
        server,
        {
          schemaVersion: 1,
          requestId: 'req.h05b.r',
          authToken: TOKEN,
          action: 'GET_CONTEXT',
          projectId: PROJECT,
          payload: { relativePath: 'reports/m04-evidence.txt', maxBytes: 8 },
        },
        { headers: { origin: ext } }
      );
      assertErrorEnvelope(res, 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
    });

    // The exact configured origin works; a different extension origin does not.
    await withDaemon({ allowedOrigins: [ext] }, async ({ server, driver }) => {
      const ok = await post(server, goodBody({ requestId: 'req.h05b.ok', idempotencyKey: 'idem.h05b.ok' }), { headers: { origin: ext } });
      assert.equal(ok.status, 200);
      const other = await post(server, goodBody({ requestId: 'req.h05b.o2' }), { headers: { origin: 'chrome-extension://other' } });
      assertErrorEnvelope(other, 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
      assert.equal(driver.invokeCount, 1);
    });
  });

  it('H13: a canceled pending dispatch is a distinct 409 CANCELLED, not a native CLI failure', async () => {
    const driver = new ControlledDriver();
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const coordinator = createInMemoryCoordinator(driver, { beforeLaunch: () => gate });
    await withDaemon({ driver, coordinator }, async ({ server }) => {
      const pending = post(server, goodBody({ requestId: 'req.h13', idempotencyKey: 'idem.h13' }));
      let runId;
      for (let i = 0; i < 400 && !runId; i++) {
        await new Promise((r) => setTimeout(r, 5));
        runId = coordinatorRunId(coordinator);
      }
      assert.ok(runId, 'pending run reserved');
      assert.equal(coordinator.getRunRecord(runId).currentState, 'QUEUED');
      const receipt = await coordinator.cancel(runId, 'user canceled while pending');
      assert.equal(receipt.acknowledged, true);

      const res = await pending;
      assertErrorEnvelope(res, 409, 'CANCELLED', 'req.h13');
      assert.notEqual(res.json.error.errorCode, 'NATIVE_CLI_FAILURE');
      assert.equal(res.json.error.details.lifecycleState, 'CANCELLED');
      assert.equal(res.json.error.details.cancellation.preLaunch, true);
      assert.equal(coordinator.getRunRecord(runId).currentState, 'CANCELLED', 'lifecycle record stays authoritative');
      assert.equal(driver.invokeCount, 0);

      // An identical retry neither relaunches nor changes classification.
      release();
      const retry = await post(server, goodBody({ requestId: 'req.h13', idempotencyKey: 'idem.h13' }));
      assertErrorEnvelope(retry, 409, 'CANCELLED', 'req.h13');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(driver.invokeCount, 0);
    });
  });

});
