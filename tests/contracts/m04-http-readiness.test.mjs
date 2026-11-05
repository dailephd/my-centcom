import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import { ContractErrorV1Schema, LoopbackHttpResponseV1Schema } from '@my-centcom/contracts';
import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { M03_HTTP_BODY_LIMIT_BYTES } from '../../apps/daemon/dist/transports/http/dispatch.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import { ControlledDriver } from '../fixtures/m04ControlledDriver.mjs';

const TOKEN = 'm04-readiness-secret-token';
const PROJECT = 'project.m03-fixture';

function goodBody(overrides = {}) {
  return {
    schemaVersion: 1,
    requestId: 'req.r-default',
    authToken: TOKEN,
    action: 'DISPATCH_PROMPT',
    projectId: PROJECT,
    pluginId: 'plugin.m03-fake',
    operationId: 'run-sentinel',
    payload: { prompt: 'M04_READINESS_PROMPT' },
    idempotencyKey: 'idem.r-default',
    ...overrides,
  };
}

/** Raw HTTP POST over the real socket; the body is sent exactly as given. */
function post(server, text) {
  return new Promise((resolve, reject) => {
    const url = new URL(server.url);
    const req = http.request(
      { host: url.hostname, port: url.port, path: '/v1/dispatch', method: 'POST', headers: { 'content-type': 'application/json' } },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          let json;
          try {
            json = JSON.parse(body);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode, text: body, json });
        });
      }
    );
    req.on('error', (err) => {
      // The server may close the socket after rejecting an oversized body; report that explicitly.
      resolve({ status: undefined, text: '', json: undefined, error: err });
    });
    req.end(text);
  });
}

function get(server, path) {
  return new Promise((resolve, reject) => {
    const url = new URL(server.url);
    http
      .get({ host: url.hostname, port: url.port, path }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
      })
      .on('error', reject);
  });
}

async function withDaemon(fn) {
  const driver = new ControlledDriver();
  const coordinator = createInMemoryCoordinator(driver);
  const counters = { authorize: 0 };
  const server = await startM03Daemon(
    {
      driver,
      authorize: (req, token) => {
        counters.authorize += 1;
        return authorizeM03Fixture(req, token);
      },
      coordinator,
      expectedToken: TOKEN,
    },
    0
  );
  try {
    return await fn({ server, driver, counters });
  } finally {
    await server.close();
  }
}

/** Body of exactly `targetBytes` UTF-8 bytes, otherwise a valid dispatch request. */
function bodyOfSize(targetBytes, overrides = {}) {
  const base = JSON.stringify(goodBody({ ...overrides, payload: { prompt: '' } }));
  const padding = 'a'.repeat(targetBytes - Buffer.byteLength(base, 'utf8'));
  const text = JSON.stringify(goodBody({ ...overrides, payload: { prompt: padding } }));
  assert.equal(Buffer.byteLength(text, 'utf8'), targetBytes);
  return text;
}

function assertEnvelope(res, status, errorCode) {
  assert.equal(res.status, status, res.text);
  assert.ok(LoopbackHttpResponseV1Schema.safeParse(res.json).success, 'valid LoopbackHttpResponseV1');
  assert.ok(ContractErrorV1Schema.safeParse(res.json.error).success, 'valid ContractErrorV1');
  assert.equal(res.json.statusCode, status);
  assert.equal(res.json.errorCode, errorCode);
  assert.equal(res.json.error.errorCode, errorCode);
}

const SENSITIVE_PATTERNS = [/stack/i, /\n\s+at /, /node_modules/i, /[A-Za-z]:\\/, /\/Users\//, /SyntaxError/, /Unexpected token/i, /FST_ERR/, new RegExp(TOKEN)];

describe('M04 HTTP boundary readiness (real Fastify routing)', () => {
  it('H01: a valid request beneath the body limit (including exactly at the limit) still succeeds', async () => {
    await withDaemon(async ({ server, driver }) => {
      assert.equal(M03_HTTP_BODY_LIMIT_BYTES, 65536);
      const small = await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h01a', idempotencyKey: 'idem.r-h01a' })));
      assert.equal(small.status, 200, small.text);
      assert.ok(LoopbackHttpResponseV1Schema.safeParse(small.json).success);
      const atLimit = await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES, { requestId: 'req.r-h01b', idempotencyKey: 'idem.r-h01b' }));
      assert.equal(atLimit.status, 200, atLimit.text);
      assert.equal(driver.invokeCount, 2);
    });
  });

  it('H02: a request above 65536 bytes returns HTTP 413 with a valid sanitized error envelope', async () => {
    await withDaemon(async ({ server }) => {
      const res = await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES + 1, { requestId: 'req.r-h02' }));
      assertEnvelope(res, 413, 'INVALID_PAYLOAD');
      assert.equal(res.json.requestId, 'req.m03-unknown', 'documented synthetic correlation identity');
      const far = await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES * 3, { requestId: 'req.r-h02b' }));
      assertEnvelope(far, 413, 'INVALID_PAYLOAD');
    });
  });

  it('H03: oversized input never reaches fixture authorization or the driver', async () => {
    await withDaemon(async ({ server, driver, counters }) => {
      await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES + 1000, { requestId: 'req.r-h03' }));
      assert.equal(counters.authorize, 0);
      assert.equal(driver.invokeCount, 0);
    });
  });

  it('H04: malformed JSON returns HTTP 400 with a valid structured error', async () => {
    await withDaemon(async ({ server }) => {
      for (const malformed of ['{"schemaVersion":1,"requestId":"req.r-h04"', '{not json}', '[1,2', '']) {
        const res = await post(server, malformed);
        assertEnvelope(res, 400, 'INVALID_PAYLOAD');
        assert.equal(res.json.requestId, 'req.m03-unknown');
      }
    });
  });

  it('H05: malformed JSON does not crash or terminate the server', async () => {
    await withDaemon(async ({ server }) => {
      await post(server, '{"broken":');
      const health = await get(server, '/health');
      assert.equal(health.status, 200);
      assert.equal(health.json.status, 'ok');
    });
  });

  it('H06: malformed JSON never invokes authorization or the driver', async () => {
    await withDaemon(async ({ server, driver, counters }) => {
      await post(server, '{"authToken":"' + TOKEN + '","requestId":');
      assert.equal(driver.invokeCount, 0);
      assert.equal(counters.authorize, 0);
    });
  });

  it('H07: sensitive internal error details do not appear in malformed or oversized responses', async () => {
    await withDaemon(async ({ server }) => {
      const responses = [
        await post(server, '{"authToken":"' + TOKEN + '","requestId":'),
        await post(server, '{bad'),
        await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES + 1)),
      ];
      for (const res of responses) {
        for (const pattern of SENSITIVE_PATTERNS) {
          assert.ok(!pattern.test(res.text), `response must not match ${pattern}: ${res.text.slice(0, 200)}`);
        }
      }
    });
  });

  it('H08: the real daemon binds to the IPv4 loopback address', async () => {
    await withDaemon(async ({ server }) => {
      const address = server.app.server.address();
      assert.equal(typeof address, 'object');
      assert.equal(address.address, '127.0.0.1');
      assert.equal(address.family, 'IPv4');
      assert.ok(server.url.startsWith('http://127.0.0.1:'));
    });
  });

  it('H09: the daemon does not expose a wildcard listener (non-loopback interface connections are refused)', async () => {
    await withDaemon(async ({ server }) => {
      const address = server.app.server.address();
      assert.notEqual(address.address, '0.0.0.0');
      assert.notEqual(address.address, '::');
      const external = Object.values(os.networkInterfaces())
        .flat()
        .filter((i) => i && i.family === 'IPv4' && !i.internal);
      // Local-only probe of this host's own non-loopback addresses; nothing leaves the machine.
      for (const iface of external.slice(0, 3)) {
        const outcome = await new Promise((resolve) => {
          const socket = net.connect({ host: iface.address, port: address.port, timeout: 1500 });
          socket.once('connect', () => { socket.destroy(); resolve('connected'); });
          socket.once('timeout', () => { socket.destroy(); resolve('timeout'); });
          socket.once('error', (err) => resolve(err.code ?? 'error'));
        });
        assert.notEqual(outcome, 'connected', `must not accept connections on ${iface.address}`);
      }
    });
  });

  it('H10: a valid request after malformed and oversized requests still succeeds', async () => {
    await withDaemon(async ({ server, driver }) => {
      await post(server, '{oops');
      await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES + 1));
      const ok = await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h10', idempotencyKey: 'idem.r-h10' })));
      assert.equal(ok.status, 200, ok.text);
      assert.equal(driver.invokeCount, 1);
    });
  });

  it('H11: existing HTTP error classifications remain unchanged', async () => {
    await withDaemon(async ({ server }) => {
      assertEnvelope(await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h11a', schemaVersion: 2 }))), 400, 'UNSUPPORTED_PROTOCOL_VERSION');
      assertEnvelope(await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h11b', authToken: 'wrong' }))), 401, 'MISSING_OR_INVALID_AUTHORIZATION');
      assertEnvelope(await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h11c', projectId: 'project.other' }))), 403, 'UNAUTHORIZED_PROJECT_OR_OPERATION');
      assertEnvelope(await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h11d', payload: 'x' }))), 400, 'INVALID_PAYLOAD');
    });
  });

  it('H12: browser-side response parsing remains compatible for new and existing error responses', async () => {
    await withDaemon(async ({ server }) => {
      const cases = [
        await post(server, '{bad'),
        await post(server, bodyOfSize(M03_HTTP_BODY_LIMIT_BYTES + 1)),
        await post(server, JSON.stringify(goodBody({ requestId: 'req.r-h12', authToken: 'wrong' }))),
      ];
      for (const res of cases) {
        // Mirrors the service worker: strict envelope parse, then ContractErrorV1 parse of the nested error.
        const envelope = LoopbackHttpResponseV1Schema.safeParse(res.json);
        assert.ok(envelope.success, 'envelope parses');
        assert.ok(ContractErrorV1Schema.safeParse(envelope.data.error).success, 'nested error parses');
        assert.equal(envelope.data.statusCode, res.status);
      }
    });
  });
});
