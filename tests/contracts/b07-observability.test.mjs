import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { createOperatorConsole } from '../../apps/daemon/dist/bootstrap/operatorConsole.js';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';
import { DiagnosticLog, DIAG_LOG_FILE_NAME } from '../../apps/daemon/dist/storage/diagnosticLog.js';
import {
  CORRELATION_HEADER, CORRELATION_ID_PATTERN, ERROR_GUIDE, formatFailure, newCorrelationId, redactMeta, redactText, makeDiagEvent,
} from '../../packages/contracts/dist/index.js';

/**
 * SW-062: application-wide observability and actionable error handling.
 *
 *  Part A  the extension service worker (REAL source bundled into a vm, FAKE chrome/fetch boundary):
 *          field-level validation errors, correlation id on the wire, typed-error preservation, stale/restarted pairing, wrong endpoint,
 *          missing activeTab grant, unknown internal failure, bounded redacted diagnostics.
 *  Part B  the daemon (REAL Fastify + SQLite + DiagnosticLog): no pairing oracle on the wire but a precise private reason in the log,
 *          field-level VALIDATION_FAILED, correlation echo, grant/approval denials, INTERNAL_ERROR not disguised, rotation and bounds.
 *  Part C  redaction primitives and the operator console `diag` command.
 *
 * Real-browser continuity (panel text -> daemon log by the same correlation id) is asserted in tests/vertical/b02-sidepanel.probe.mjs.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ext = path.join(ROOT, 'apps', 'extension');
const EXT_ID = 'p'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const PANEL = `${ORIGIN}/sidepanel/index.html`;
const PORT = 41555;
const ENDPOINT = `http://127.0.0.1:${PORT}`;
const goodSender = Object.freeze({ id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 0 });

// ---------------------------------------------------------------------------------------------------------------------------------
// Part A harness
// ---------------------------------------------------------------------------------------------------------------------------------

function makeWorker() {
  const out = buildSync({
    entryPoints: [path.join(ext, 'src', 'background', 'secureWorker.ts')], bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022', logLevel: 'silent',
  });
  const state = { listener: undefined, calls: [], queue: [], tabs: new Map(), now: Date.now() };
  class FakeDate extends Date { static now() { return state.now; } }
  const chrome = {
    runtime: { id: EXT_ID, getURL: (p) => `${ORIGIN}/${String(p).replace(/^\//, '')}`, onMessage: { addListener: (fn) => { state.listener = fn; } }, getManifest: () => ({ version: '9.9.9' }) },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    tabs: { get: async (id) => { const t = state.tabs.get(id); if (!t) throw new Error('No tab'); return t; } },
    scripting: { executeScript: async () => { throw new Error('no scripted injection'); } },
  };
  const fakeFetch = (url, init) => { state.calls.push({ url: String(url), init }); const next = state.queue.shift(); if (!next) return Promise.reject(new TypeError('Failed to fetch')); return typeof next === 'function' ? next(url, init) : Promise.resolve(next); };
  const sandbox = { chrome, fetch: fakeFetch, URL, AbortSignal, TextDecoder, TextEncoder, crypto: globalThis.crypto, Date: FakeDate, console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout };
  vm.createContext(sandbox);
  vm.runInContext(out.outputFiles[0].text, sandbox);
  /** The raw reply, `diag` included. */
  const send = (message, sender = goodSender) => new Promise((resolve) => {
    assert.equal(state.listener(message, sender, (r) => resolve(JSON.parse(JSON.stringify(r)))), true);
  });
  return { state, send };
}

const jsonResponse = (status, body, url, headers = {}) => {
  const res = new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
  Object.defineProperty(res, 'url', { value: url });
  return res;
};
const SECRET_BEARER = 'SECRET_BEARER_VALUE_0123456789_abcdef';
const pairOk = () => jsonResponse(200, { schemaVersion: 1, principalId: 'prin.x', bearerToken: SECRET_BEARER, pairedOrigin: ORIGIN, expiresAt: new Date(Date.now() + 3600e3).toISOString() }, `${ENDPOINT}/v1/pairing/complete`);
const PAIR = { type: 'PAIR', port: PORT, challengeId: 'chal.AbC_def-123', code: 'abcDEF123_-xyz12' };
const CORR = CORRELATION_ID_PATTERN;

async function pairedWorker() {
  const w = makeWorker();
  w.state.queue.push(pairOk());
  assert.equal((await w.send(PAIR)).ok, true);
  w.state.calls.length = 0;
  return w;
}
const exportText = async (w) => { const r = await w.send({ type: 'GET_DIAGNOSTICS' }); assert.equal(r.ok, true); return r.text; };

describe('SW-112 Connected Tools crosses Chrome JSON messaging through the real worker', () => {
  it('list and discover omit optional toolId on the wire and reach the exact backend route', async () => {
    const w = await pairedWorker();
    for (const action of ['list', 'discover']) {
      // Chrome messaging drops undefined object fields; direct panel/backend stubs hid this boundary.
      const wire = JSON.parse(JSON.stringify({ type: 'CONNECTED_TOOLS', action, toolId: undefined, userActivation: action !== 'list' }));
      assert.equal(Object.hasOwn(wire, 'toolId'), false);
      w.state.queue.push(jsonResponse(200, { schemaVersion: 1, tools: [] }, `${ENDPOINT}/v1/connected-tools`));
      const reply = await w.send(wire);
      assert.equal(reply.ok, true, JSON.stringify(reply));
      assert.equal(reply.type, 'CONNECTED_TOOLS');
      const request = w.state.calls.at(-1);
      assert.equal(request.url, `${ENDPOINT}/v1/connected-tools`);
      assert.deepEqual(JSON.parse(request.init.body), { schemaVersion: 1, action });
    }
    assert.equal(w.state.calls.length, 2);
  });

  it('mutations still require a tool ID, user activation and the exact panel sender; unknown fields refuse', async () => {
    const w = await pairedWorker();
    for (const action of ['review', 'disable', 'revoke', 'enable']) {
      for (const input of [{ type: 'CONNECTED_TOOLS', action, userActivation: true }, { type: 'CONNECTED_TOOLS', action, toolId: undefined, userActivation: true }]) {
        const reply = await w.send(input);
        assert.equal(reply.code, 'INVALID_FIELD');
        assert.deepEqual(reply.diag.fields, [{ field: 'toolId', reason: 'MISSING' }]);
      }
    }
    const mutation = { type: 'CONNECTED_TOOLS', action: 'review', toolId: 'plugin.my-dev-kit', userActivation: true };
    assert.equal((await w.send({ ...mutation, userActivation: false })).code, 'NO_USER_ACTION');
    assert.equal((await w.send(mutation, { ...goodSender, id: 'a'.repeat(32) })).code, 'SENDER_DENIED');
    assert.equal((await w.send({ type: 'CONNECTED_TOOLS', action: 'list', userActivation: false, executable: 'forbidden' })).code, 'INVALID_FIELD');
    assert.equal(w.state.calls.length, 0, 'refusals occur before any HTTP request');
    w.state.queue.push(jsonResponse(200, { schemaVersion: 1, tools: [] }, `${ENDPOINT}/v1/connected-tools`));
    assert.equal((await w.send(JSON.parse(JSON.stringify(mutation)))).ok, true);
    assert.deepEqual(JSON.parse(w.state.calls[0].init.body), { schemaVersion: 1, action: 'review', toolId: 'plugin.my-dev-kit' });
  });
});

describe('SW-062 A1: the live "FAILED INVALID_REQUEST" is now field-level (REPRODUCED with controlled inputs)', () => {
  // The daemon never answers INVALID_REQUEST (it uses VALIDATION_FAILED); before SW-062 the ONLY producer was the worker's message parser, which
  // collapsed every field defect into one label. These are the controlled inputs that reproduced it.
  const cases = [
    ['blank challenge id', { ...PAIR, challengeId: '' }, [{ field: 'challengeId', reason: 'EMPTY' }]],
    ['blank code', { ...PAIR, code: '' }, [{ field: 'code', reason: 'EMPTY' }]],
    ['pasted label "challenge-id=chal...."', { ...PAIR, challengeId: 'challenge-id=chal.AbC_def-123' }, [{ field: 'challengeId', reason: 'BAD_FORMAT' }]],
    ['pasted label "code=...."', { ...PAIR, code: 'code=abcDEF123_-xyz12' }, [{ field: 'code', reason: 'BAD_FORMAT' }]],
    ['code with an inner space', { ...PAIR, code: 'abcDEF 123xyz12' }, [{ field: 'code', reason: 'BAD_FORMAT' }]],
    ['port 0', { ...PAIR, port: 0 }, [{ field: 'port', reason: 'OUT_OF_RANGE' }]],
    ['port above 65535', { ...PAIR, port: 70000 }, [{ field: 'port', reason: 'OUT_OF_RANGE' }]],
    ['port as a string', { ...PAIR, port: '47831' }, [{ field: 'port', reason: 'WRONG_TYPE' }]],
    ['two bad fields at once', { ...PAIR, challengeId: '', code: '' }, [{ field: 'challengeId', reason: 'EMPTY' }, { field: 'code', reason: 'EMPTY' }]],
  ];
  for (const [label, message, fields] of cases) {
    it(`${label} -> INVALID_FIELD naming the field, with an action and a correlation id; no network access`, async () => {
      const w = makeWorker();
      const r = await w.send(message);
      assert.equal(r.ok, false);
      assert.equal(r.code, 'INVALID_FIELD');
      assert.deepEqual(r.diag.fields, fields);
      assert.equal(r.diag.operation, 'Pairing with the daemon');
      assert.equal(r.diag.component, 'WORKER');
      assert.match(r.diag.correlationId, CORR);
      assert.match(r.diag.action, /Correct the named field/);
      assert.equal(w.state.calls.length, 0, 'invalid input never reaches the network');
      const text = formatFailure(r.diag);
      assert.ok(text.startsWith('FAILED INVALID_FIELD\n'), text);
      assert.match(text, /Pairing with the daemon failed \(reported by: extension service worker\)/);
      assert.match(text, new RegExp(`Fields: ${fields[0].field} \\(${fields[0].reason}\\)`));
      assert.match(text, /Correlation id: corr\./);
    });
  }

  it('a well-formed PAIR passes the parser (the same input reaches the network, so only the field defects above were the cause)', async () => {
    const w = makeWorker();
    const r = await w.send(PAIR);
    assert.equal(r.code, 'DAEMON_UNREACHABLE');
    assert.equal(w.state.calls.length, 1);
  });

  it('missing, unexpected and wrongly typed fields are named; unknown types and non-objects stay INVALID_REQUEST', async () => {
    const w = makeWorker();
    let r = await w.send({ type: 'PAIR', port: PORT, challengeId: 'chal.x' });
    assert.deepEqual([r.code, r.diag.fields], ['INVALID_FIELD', [{ field: 'code', reason: 'MISSING' }]]);
    r = await w.send({ ...PAIR, extra: 1 });
    assert.deepEqual([r.code, r.diag.fields], ['INVALID_FIELD', [{ field: 'extra', reason: 'UNEXPECTED_FIELD' }]]);
    r = await w.send({ type: 'CAPTURE', tabId: '7', userActivation: 'yes' });
    assert.deepEqual(r.diag.fields, [{ field: 'tabId', reason: 'WRONG_TYPE' }, { field: 'userActivation', reason: 'WRONG_TYPE' }]);
    r = await w.send({ type: 'CANCEL', runId: 'run.1', reason: '' });
    assert.deepEqual(r.diag.fields, [{ field: 'reason', reason: 'EMPTY' }]);
    r = await w.send({ type: 'NOPE' });
    assert.deepEqual([r.code, r.diag.fields], ['INVALID_REQUEST', [{ field: 'type', reason: 'NOT_ALLOWED' }]]);
    for (const junk of ['text', 5, null, [1], undefined]) assert.equal((await w.send(junk)).code, 'INVALID_REQUEST');
    assert.equal(w.state.calls.length, 0);
  });

  it('the rejected VALUE never appears in the reply or the diagnostics (a mistyped code is a secret)', async () => {
    const w = makeWorker();
    const canary = 'CANARY-SECRET code with spaces 9f8e7d6c5b4a';
    const r = await w.send({ ...PAIR, code: canary });
    assert.equal(r.code, 'INVALID_FIELD');
    assert.equal(JSON.stringify(r).includes('CANARY'), false);
    assert.equal((await exportText(w)).includes('CANARY'), false);
  });
});

describe('SW-062 A2: typed errors survive the boundary; correlation id is continuous', () => {
  it('the same correlation id is sent to the daemon, kept in the worker log and returned to the panel', async () => {
    const w = await pairedWorker();
    w.state.queue.push(jsonResponse(403, { error: { code: 'GRANT_DENIED' } }, `${ENDPOINT}/v1/runs/prepare`));
    const r = await w.send({ type: 'PREPARE', projectId: 'project.a', pluginId: 'plugin.b', operationId: 'op.c', prompt: 'SECRET_PROMPT_TEXT' });
    assert.equal(r.code, 'GRANT_DENIED');
    const sent = w.state.calls[0].init.headers[CORRELATION_HEADER];
    assert.match(sent, CORR);
    assert.equal(r.diag.correlationId, sent);
    assert.equal(r.diag.component, 'AUTH');
    assert.equal(r.diag.httpStatus, 403);
    assert.match(r.diag.action, /grant <principal-id>/);
    const text = await exportText(w);
    const mine = text.split('\n').filter((l) => l.includes(`corr=${sent}`));
    assert.ok(mine.some((l) => l.includes('TRANSPORT/POST /v1/runs/prepare HTTP_RESPONSE')), mine.join('\n'));
    assert.ok(mine.some((l) => l.includes('AUTH/PREPARE GRANT_DENIED')), mine.join('\n'));
    assert.equal(text.includes('SECRET_PROMPT_TEXT'), false, 'the prompt is never logged');
    assert.equal(text.includes(SECRET_BEARER), false, 'the bearer is never logged');
  });

  it('each action gets its own id; the id on the wire is never taken from the panel', async () => {
    const w = await pairedWorker();
    const ids = new Set();
    for (let i = 0; i < 5; i += 1) {
      w.state.queue.push(jsonResponse(404, { error: { code: 'NOT_FOUND' } }, `${ENDPOINT}/v1/runs/run.1/status`));
      const r = await w.send({ type: 'GET_STATUS', runId: 'run.1' });
      ids.add(r.diag.correlationId);
    }
    assert.equal(ids.size, 5);
    const forged = await w.send({ type: 'GET_STATUS', runId: 'run.1', correlationId: 'corr.forgedforgedforged' });
    assert.equal(forged.code, 'INVALID_FIELD', 'a panel-supplied correlation id is an unexpected field');
  });

  it('daemon codes are preserved with their field-level detail; daemon free text and hostile detail are dropped', async () => {
    const w = await pairedWorker();
    w.state.queue.push(jsonResponse(400, { error: { code: 'VALIDATION_FAILED', fields: [{ field: 'params.prompt', reason: 'TOO_LONG' }, { field: '<script>', reason: 'TOO_LONG' }, { field: 'x', reason: 'LEAK_REASON_TEXT' }], detail: 'LEAK_DETAIL' } }, `${ENDPOINT}/v1/runs/prepare`));
    const r = await w.send({ type: 'PREPARE', projectId: 'project.a', pluginId: 'plugin.b', operationId: 'op.c', prompt: 'p' });
    assert.equal(r.code, 'VALIDATION_FAILED');
    assert.deepEqual(r.diag.fields, [{ field: 'params.prompt', reason: 'TOO_LONG' }]);
    assert.equal(JSON.stringify(r).includes('LEAK'), false);
    assert.equal(r.diag.component, 'DAEMON');
    const cases = [
      [403, 'APPROVAL_DENIED', 'APPROVAL_DENIED', /approve <run-id>/],
      [409, 'STATE_CONFLICT', 'STATE_CONFLICT', /status/],
      [500, 'WHATEVER', 'SERVER_ERROR', /correlation id/i],
      [403, '<script>alert(1)</script>', 'DENIED', /correlation id/i],
    ];
    for (const [status, code, expected, action] of cases) {
      w.state.queue.push(jsonResponse(status, { error: { code } }, `${ENDPOINT}/v1/runs/run.1/approve`));
      const e = await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' });
      assert.equal(e.code, expected);
      assert.match(e.diag.action, action);
      assert.match(e.diag.correlationId, CORR);
    }
  });

  it('an unknown internal failure stays INTERNAL_ERROR: it is never disguised as a validation, permission or tab problem', async () => {
    const w = makeWorker();
    w.state.tabs.set(7, { id: 7, windowId: 1, active: true, get url() { throw new Error('boom C:\\Users\\someone\\secret.txt'); } });
    const r = await w.send({ type: 'CAPTURE', tabId: 7, userActivation: true });
    assert.equal(r.code, 'INTERNAL_ERROR');
    assert.equal(r.diag.component, 'WORKER');
    assert.equal(JSON.stringify(r).includes('someone'), false);
    assert.equal((await exportText(w)).includes('someone'), false, 'the exception text (which can hold paths) is not logged');
  });
});

describe('SW-062 A3: transport, pairing state and activeTab diagnostics', () => {
  it('wrong daemon endpoint: unreachable names the port; a non-daemon answer is UNEXPECTED_RESPONSE with a different action', async () => {
    const w = makeWorker();
    let r = await w.send(PAIR);
    assert.equal(r.code, 'DAEMON_UNREACHABLE');
    assert.equal(r.diag.component, 'TRANSPORT');
    assert.equal(r.diag.note, `PORT=${PORT}`);
    assert.match(r.diag.action, /port equals the one it printed/);
    w.state.queue.push(new Response('<html>not a daemon</html>', { status: 200, headers: { 'content-type': 'text/html' } }));
    Object.defineProperty(w.state.queue[0], 'url', { value: `${ENDPOINT}/v1/pairing/complete` });
    r = await w.send(PAIR);
    assert.equal(r.code, 'UNEXPECTED_RESPONSE');
    assert.match(r.diag.note, /NOT_A_DAEMON_RESPONSE/);
    assert.match(r.diag.action, /same version|another local program/);
    const text = await exportText(w);
    assert.match(text, /TRANSPORT\/POST \/v1\/pairing\/complete DAEMON_UNREACHABLE outcome=FAILED/);
  });

  it('timeouts are reported as DAEMON_TIMEOUT', async () => {
    const w = makeWorker();
    w.state.queue.push(() => Promise.reject(Object.assign(new Error('t'), { name: 'TimeoutError' })));
    assert.equal((await w.send(PAIR)).code, 'DAEMON_TIMEOUT');
  });

  it('PAIRING_DENIED is one uniform message that does not say why (no authentication oracle)', async () => {
    const w = makeWorker();
    const seen = new Set();
    for (let i = 0; i < 3; i += 1) {
      w.state.queue.push(jsonResponse(403, { error: { code: 'PAIRING_DENIED' } }, `${ENDPOINT}/v1/pairing/complete`));
      const r = await w.send(PAIR);
      assert.equal(r.code, 'PAIRING_DENIED');
      seen.add(`${r.diag.message}|${r.diag.action}`);
    }
    assert.equal(seen.size, 1);
    assert.match([...seen][0], /deliberately does not say which/);
  });

  it('never paired, expired, rejected by the daemon and disconnected each say so (restarted worker / stale pairing)', async () => {
    const fresh = makeWorker();
    let r = await fresh.send({ type: 'GET_STATUS', runId: 'run.1' });
    assert.equal(r.code, 'NOT_PAIRED');
    assert.match(r.diag.note, /^NEVER_PAIRED_SINCE_WORKER_START=/);
    assert.match(r.diag.message, /service worker restarted/);

    const expiring = makeWorker();
    expiring.state.queue.push(jsonResponse(200, { schemaVersion: 1, principalId: 'prin.x', bearerToken: SECRET_BEARER, pairedOrigin: ORIGIN, expiresAt: new Date(Date.now() + 5000).toISOString() }, `${ENDPOINT}/v1/pairing/complete`));
    assert.equal((await expiring.send(PAIR)).ok, true);
    expiring.state.now += 3600e3; // the worker's clock (Date.now inside the sandbox)
    r = await expiring.send({ type: 'GET_STATUS', runId: 'run.1' });
    assert.equal(r.code, 'NOT_PAIRED');
    assert.equal(r.diag.note, 'PAIRING_EXPIRED');

    const rejected = await pairedWorker();
    rejected.state.queue.push(jsonResponse(401, { error: { code: 'UNAUTHENTICATED' } }, `${ENDPOINT}/v1/runs/run.1/status`));
    assert.equal((await rejected.send({ type: 'GET_STATUS', runId: 'run.1' })).code, 'UNAUTHENTICATED');
    r = await rejected.send({ type: 'GET_STATUS', runId: 'run.1' });
    assert.equal(r.diag.note, 'DAEMON_REJECTED_THE_SESSION');

    const gone = await pairedWorker();
    assert.equal((await gone.send({ type: 'DISCONNECT' })).ok, true);
    r = await gone.send({ type: 'GET_STATUS', runId: 'run.1' });
    assert.equal(r.diag.note, 'DISCONNECTED_BY_USER');
  });

  it('missing activeTab grant: a tab whose URL Chrome withholds is TAB_ACCESS_NOT_GRANTED with the toolbar-icon action; nothing is injected', async () => {
    const w = makeWorker();
    w.state.tabs.set(7, { id: 7, windowId: 1, active: true });
    const r = await w.send({ type: 'CAPTURE', tabId: 7, userActivation: true });
    assert.equal(r.code, 'TAB_ACCESS_NOT_GRANTED');
    assert.match(r.diag.action, /toolbar icon/);
    assert.equal(r.diag.operation, 'Capturing the selection');
    assert.match(formatFailure(r.diag), /^FAILED TAB_ACCESS_NOT_GRANTED\n/);
  });

  it('every error code the worker can emit has a guide entry (message + next action), so no failure is shown as a bare label', () => {
    const src = fs.readFileSync(path.join(ext, 'src', 'background', 'secureWorker.ts'), 'utf8');
    const union = /export type ErrorCode =([\s\S]*?);\r?\n/.exec(src)[1];
    const codes = [...union.matchAll(/'([A-Z_]+)'/g)].map((m) => m[1]);
    assert.ok(codes.length > 40);
    for (const c of codes) { assert.ok(ERROR_GUIDE[c], `no guide for ${c}`); assert.ok(ERROR_GUIDE[c].message.length > 10 && ERROR_GUIDE[c].action.length > 5, c); }
    for (const c of ['COMPOSER_UNAVAILABLE', 'COMPOSER_NOT_EMPTY', 'READBACK_MISMATCH', 'INSERT_FAILED', 'INSERT_NOT_PERMITTED', 'NO_ORIGIN_BINDING', 'RETURN_CHANGED', 'DOCUMENT_CHANGED', 'SELECTION_CHANGED', 'CAPTURE_NOT_PERMITTED', 'GRANT_DENIED', 'APPROVAL_DENIED']) assert.ok(ERROR_GUIDE[c], c);
  });

  it('snapshot/composer failures surface through the SAME envelope (operation, component, action, correlation id)', async () => {
    const w = makeWorker();
    const r = await w.send({ type: 'INSERT_RETURN', returnId: `ret.${'a'.repeat(32)}`, userActivation: true });
    assert.equal(r.code, 'NO_RETURN');
    assert.equal(r.diag.component, 'SNAPSHOT');
    assert.equal(r.diag.operation, 'Inserting the result into the composer');
    assert.match(r.diag.correlationId, CORR);
    const p = await w.send({ type: 'PREPARE_RETURN', runId: 'run.unknown' });
    assert.equal(p.diag.operation, 'Preparing the result for return');
  });
});

describe('SW-062 A4: worker diagnostics are bounded, redacted and exportable', () => {
  it('the ring never exceeds its bound under load, and the export names state without secrets', async () => {
    const w = await pairedWorker();
    for (let i = 0; i < 400; i += 1) await w.send({ type: 'PAIR', port: 0, challengeId: 'c', code: 'c' });
    const r = await w.send({ type: 'GET_DIAGNOSTICS' });
    assert.equal(r.ok, true);
    assert.ok(r.count <= 200, String(r.count));
    assert.ok(r.text.split('\n').length <= 200 + 6);
    assert.match(r.text, /extensionVersion=9\.9\.9 workerStartedAt=/);
    assert.match(r.text, /paired=true port=41555 sessionExpiresAt=/);
    assert.equal(r.text.includes(SECRET_BEARER), false);
    assert.equal(/Bearer /.test(r.text), false);
  });

  it('GET_DIAGNOSTICS is read-only and sender-checked', async () => {
    const w = makeWorker();
    const forged = await w.send({ type: 'GET_DIAGNOSTICS' }, { id: EXT_ID, url: 'https://chatgpt.com/', origin: 'https://chatgpt.com', frameId: 0 });
    assert.equal(forged.code, 'SENDER_DENIED');
    assert.equal(w.state.calls.length, 0);
    assert.equal((await w.send({ type: 'GET_DIAGNOSTICS', extra: 1 })).code, 'INVALID_FIELD');
  });
});

// ---------------------------------------------------------------------------------------------------------------------------------
// Part B: the daemon
// ---------------------------------------------------------------------------------------------------------------------------------

const O1 = `chrome-extension://${'a'.repeat(32)}`;
const O2 = `chrome-extension://${'b'.repeat(32)}`;
const PLUGIN = 'plugin.obs';
const OP = 'op.read';
const clock = { now: Date.now() };
const resolver = createOperationCatalog([{ pluginId: PLUGIN, operationId: OP, effectClass: 'read', verified: true }]).resolve;
const BASE = path.resolve(ROOT, '.switchyard-dev', 'cache', 'sw062');
let dir, ledger, authority, coordinator, app, base, diag, logDir, seq = 0;

function call(method, p, { headers = {}, body, raw } = {}) {
  return new Promise((res, rej) => {
    const u = new URL(base);
    const payload = raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined;
    const h = { ...headers };
    if (payload !== undefined) { h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(payload); }
    const r = http.request({ host: u.hostname, port: u.port, path: p, method, headers: h }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => { const text = Buffer.concat(chunks).toString('utf8'); let json; try { json = JSON.parse(text); } catch { /* not json */ } res({ status: resp.statusCode, headers: resp.headers, text, json }); });
    });
    r.on('error', rej);
    if (payload !== undefined) r.write(payload);
    r.end();
  });
}
const fileLog = () => fs.readdirSync(logDir).sort().map((f) => fs.readFileSync(path.join(logDir, f), 'utf8')).join('');
const events = (corr) => diag.recent(200, corr);
const pairBody = (challengeId, code) => ({ schemaVersion: 1, challengeId, code });

describe('SW-062 B: daemon pairing, validation, correlation and denial logging (real HTTP + SQLite + log files)', () => {
  before(async () => {
    fs.mkdirSync(BASE, { recursive: true });
    dir = path.join(BASE, `b07-${randomBytes(5).toString('hex')}`);
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, '.sw062-owner'), 'owned by SW-062 b07-observability.test.mjs\n', { flag: 'wx' });
    logDir = path.join(dir, 'logs');
    diag = new DiagnosticLog({ dir: logDir, now: () => clock.now });
    ledger = new SqliteLedger(path.join(dir, 'ledger.db'));
    authority = new PairedAuthority({ ledger, now: () => clock.now, resolveVerifiedOperationEffect: resolver });
    coordinator = new DurableIntentCoordinator(ledger, () => clock.now, authority);
    coordinator.recoverOnStartup();
    const repo = path.join(dir, 'repo');
    fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
    authority.registerApprovedProject('project.main', repo);
    app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger, diag } });
    await app.listen({ host: '127.0.0.1', port: 0 });
    base = `http://127.0.0.1:${app.server.address().port}`;
  });
  after(async () => {
    try { await app.close(); } finally { ledger.close(); }
    if (dir && fs.existsSync(path.join(dir, '.sw062-owner'))) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  });

  it('every refusal looks identical on the wire (no oracle) but the PRIVATE log records the precise reason under the request correlation id', async () => {
    const good = authority.issuePairingChallenge(O1);
    const usedCh = authority.issuePairingChallenge(O1);
    assert.equal((await call('POST', '/v1/pairing/complete', { headers: { origin: O1 }, body: pairBody(usedCh.challengeId, usedCh.code) })).status, 200);
    const expiredCh = authority.issuePairingChallenge(O1);
    const otherOriginCh = authority.issuePairingChallenge(O1);
    const attempts = [
      ['INVALID', pairBody('chal.doesnotexist', 'WRONGCODE0123456'), O1],
      ['INVALID', pairBody(good.challengeId, 'WRONGCODE0123456'), O1],
      ['USED', pairBody(usedCh.challengeId, usedCh.code), O1],
      ['ORIGIN', pairBody(otherOriginCh.challengeId, otherOriginCh.code), O2],
    ];
    const bodies = new Set();
    for (const [reason, body, origin] of attempts) {
      const corr = newCorrelationId();
      const r = await call('POST', '/v1/pairing/complete', { headers: { origin, [CORRELATION_HEADER]: corr }, body });
      assert.equal(r.status, 403);
      assert.deepEqual(r.json, { error: { code: 'PAIRING_DENIED' } });
      assert.equal(r.headers[CORRELATION_HEADER], corr, 'the caller-supplied id is echoed');
      bodies.add(r.text);
      const ev = events(corr).find((e) => e.event === 'PAIRING_DENIED');
      assert.ok(ev, JSON.stringify(events(corr)));
      assert.equal(ev.meta.internalReason, reason);
      assert.equal(ev.outcome, 'DENIED');
    }
    assert.equal(bodies.size, 1, 'identical bodies for every cause');
    clock.now += 3600e3; // past the challenge lifetime
    const corr = newCorrelationId();
    const r = await call('POST', '/v1/pairing/complete', { headers: { origin: O1, [CORRELATION_HEADER]: corr }, body: pairBody(expiredCh.challengeId, expiredCh.code) });
    assert.equal(r.text, [...bodies][0]);
    assert.equal(events(corr).find((e) => e.event === 'PAIRING_DENIED').meta.internalReason, 'EXPIRED');
    const log = fileLog();
    for (const secret of [good.code, usedCh.code, expiredCh.code, otherOriginCh.code, 'WRONGCODE0123456']) assert.equal(log.includes(secret), false, 'no pairing code is ever written');
    clock.now -= 3600e3;
  });

  it('a successful pairing logs the principal, never the bearer or the code', async () => {
    const ch = authority.issuePairingChallenge(O2);
    const corr = newCorrelationId();
    const r = await call('POST', '/v1/pairing/complete', { headers: { origin: O2, [CORRELATION_HEADER]: corr }, body: pairBody(ch.challengeId, ch.code) });
    assert.equal(r.status, 200);
    assert.ok(events(corr).some((e) => e.event === 'PAIRING_COMPLETED' && e.outcome === 'OK'));
    const log = fileLog();
    assert.equal(log.includes(r.json.bearerToken), false);
    assert.equal(log.includes(ch.code), false);
    const http = events(corr).find((e) => e.component === 'DAEMON');
    assert.equal(http.meta.status, 200);
    assert.equal(typeof http.elapsedMs, 'number');
  });

  it('VALIDATION_FAILED carries field names and a fixed reason, never the value; the value is not logged either', async () => {
    const canary = 'CANARY_SECRET_0123456789';
    const cases = [
      [{ schemaVersion: 1, challengeId: '', code: canary }, [{ field: 'challengeId', reason: 'EMPTY' }]],
      [{ schemaVersion: 1, code: canary }, [{ field: 'challengeId', reason: 'MISSING' }]],
      [{ schemaVersion: 1, challengeId: 5, code: canary }, [{ field: 'challengeId', reason: 'WRONG_TYPE' }]],
      [{ schemaVersion: 1, challengeId: 'chal.x', code: canary, extra: 1 }, [{ field: 'extra', reason: 'UNEXPECTED_FIELD' }]],
      [{ schemaVersion: 1, challengeId: 'chal.x', code: canary.repeat(10) }, [{ field: 'code', reason: 'TOO_LONG' }]],
    ];
    for (const [body, fields] of cases) {
      const corr = newCorrelationId();
      const r = await call('POST', '/v1/pairing/complete', { headers: { origin: O1, [CORRELATION_HEADER]: corr }, body });
      assert.equal(r.status, 400, r.text);
      assert.equal(r.json.error.code, 'VALIDATION_FAILED');
      assert.deepEqual(r.json.error.fields, fields);
      assert.equal(r.text.includes('CANARY'), false);
      assert.ok(events(corr).some((e) => e.event === 'VALIDATION_FAILED' && String(e.meta.fields).includes(fields[0].field)));
    }
    assert.equal(fileLog().includes('CANARY'), false);
    const bad = await call('POST', '/v1/pairing/complete', { headers: { origin: O1 }, raw: '{ not json' });
    assert.equal(bad.json.error.code, 'MALFORMED_REQUEST');
  });

  it('a hostile or malformed correlation header is replaced, never trusted or logged', async () => {
    for (const hostile of ['x'.repeat(300), 'corr.bad value', 'corr.<script>', 'nope', 'corr.short']) {
      const r = await call('GET', '/health', { headers: { [CORRELATION_HEADER]: hostile } }).catch(() => undefined);
      if (!r) continue; // some values are rejected by the HTTP client itself
      assert.match(r.headers[CORRELATION_HEADER], CORR);
      assert.notEqual(r.headers[CORRELATION_HEADER], hostile);
    }
    const none = await call('GET', '/health');
    assert.match(none.headers[CORRELATION_HEADER], CORR);
    assert.equal(fileLog().includes('<script>'), false);
  });

  it('denied project/operation grants and invalid approvals are logged with ids (not content) and typed on the wire', async () => {
    const ch = authority.issuePairingChallenge(O1);
    const paired = await call('POST', '/v1/pairing/complete', { headers: { origin: O1 }, body: pairBody(ch.challengeId, ch.code) });
    const auth = { origin: O1, authorization: `Bearer ${paired.json.bearerToken}` };
    const prep = (n) => ({ schemaVersion: 1, requestId: `req.${n}`, projectId: 'project.main', pluginId: PLUGIN, operationId: OP, idempotencyKey: `idem.${n}`, params: { prompt: 'SECRET_PROMPT_TEXT\n```x```' }, requestedAt: new Date(clock.now).toISOString(), requiresUserApproval: true });
    seq += 1;
    let corr = newCorrelationId();
    let r = await call('POST', '/v1/runs/prepare', { headers: { ...auth, [CORRELATION_HEADER]: corr }, body: prep(seq) });
    assert.equal(r.status, 403);
    assert.deepEqual(r.json, { error: { code: 'GRANT_DENIED' } });
    const denied = events(corr).find((e) => e.event === 'GRANT_DENIED');
    assert.equal(denied.component, 'AUTH');
    assert.equal(denied.meta.pluginId, PLUGIN);
    assert.equal(denied.meta.operationId, OP);

    authority.grantOperation(paired.json.principalId, 'project.main', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
    seq += 1;
    corr = newCorrelationId();
    r = await call('POST', '/v1/runs/prepare', { headers: { ...auth, [CORRELATION_HEADER]: corr }, body: prep(seq) });
    assert.equal(r.status, 202);
    const runId = r.json.runId;
    assert.ok(events(corr).some((e) => e.event === 'RUN_PREPARED' && e.meta.runId === runId));

    const proof = authority.issueLocalApprovalChallenge({ principalId: paired.json.principalId, runId });
    corr = newCorrelationId();
    r = await call('POST', `/v1/runs/${runId}/approve`, { headers: { ...auth, [CORRELATION_HEADER]: corr }, body: { schemaVersion: 1, approvalId: proof.approvalId, approvalCode: 'WRONGAPPROVAL0123' } });
    assert.equal(r.status, 403);
    assert.equal(r.json.error.code, 'APPROVAL_DENIED');
    assert.ok(events(corr).some((e) => e.event === 'APPROVAL_DENIED' && e.outcome === 'DENIED'));

    corr = newCorrelationId();
    r = await call('POST', `/v1/runs/${runId}/status`, { headers: { origin: O1, authorization: 'Bearer notarealtoken', [CORRELATION_HEADER]: corr }, body: { schemaVersion: 1 } });
    assert.equal(r.status, 401);
    assert.ok(events(corr).some((e) => e.event === 'UNAUTHENTICATED' && e.outcome === 'DENIED'));

    const log = fileLog();
    for (const forbidden of ['SECRET_PROMPT_TEXT', paired.json.bearerToken, proof.approvalCode, 'WRONGAPPROVAL0123', 'notarealtoken']) assert.equal(log.includes(forbidden), false, `${forbidden} leaked into the log`);
  });

  it('an unexpected exception is INTERNAL_ERROR (never a validation error); only its class is logged, not its message', async () => {
    const ch = authority.issuePairingChallenge(O1);
    const paired = await call('POST', '/v1/pairing/complete', { headers: { origin: O1 }, body: pairBody(ch.challengeId, ch.code) });
    const original = authority.authorize.bind(authority);
    authority.authorize = () => { throw new TypeError('boom at C:\\Users\\someone\\private\\file.txt token=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123'); };
    try {
      const corr = newCorrelationId();
      const r = await call('POST', '/v1/runs/prepare', {
        headers: { origin: O1, authorization: `Bearer ${paired.json.bearerToken}`, [CORRELATION_HEADER]: corr },
        body: { schemaVersion: 1, requestId: 'req.z', projectId: 'project.main', pluginId: PLUGIN, operationId: OP, idempotencyKey: 'idem.z', params: { prompt: 'p' }, requestedAt: new Date(clock.now).toISOString(), requiresUserApproval: true },
      });
      assert.equal(r.status, 500);
      assert.deepEqual(r.json, { error: { code: 'INTERNAL_ERROR' } });
      const ev = events(corr).find((e) => e.event === 'INTERNAL_ERROR' && e.level === 'ERROR');
      assert.ok(ev);
      assert.equal(ev.meta.errorClass, 'TypeError');
    } finally { authority.authorize = original; }
    const log = fileLog();
    assert.equal(log.includes('someone'), false);
    assert.equal(log.includes('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123'), false);
  });

  it('log files are JSON Lines of sanitised events inside the private logs directory', () => {
    const files = fs.readdirSync(logDir);
    assert.ok(files.includes(DIAG_LOG_FILE_NAME));
    for (const line of fileLog().trim().split('\n')) {
      const e = JSON.parse(line);
      assert.match(e.ts, /^\d{4}-\d\d-\d\dT/);
      assert.ok(['DEBUG', 'INFO', 'WARN', 'ERROR'].includes(e.level));
      assert.ok(e.component && e.operation && e.event);
      if (e.correlationId) assert.match(e.correlationId, CORR);
      assert.ok(Buffer.byteLength(line) <= 2048);
    }
  });
});

describe('SW-062 C: rotation, bounds, redaction primitives and the operator console', () => {
  const tmp = () => { fs.mkdirSync(BASE, { recursive: true }); return fs.mkdtempSync(path.join(BASE, 'rot-')); };

  it('the log is size-bounded and rotated: the total on disk never exceeds maxBytes x maxFiles and the oldest data is dropped', () => {
    const d = tmp();
    try {
      const log = new DiagnosticLog({ dir: path.join(d, 'logs'), maxBytes: 4096, maxFiles: 3 });
      for (let i = 0; i < 600; i += 1) log.info('DAEMON', 'load.test', 'LOAD_EVENT', { correlationId: newCorrelationId(), outcome: 'OK', meta: { i, pad: 'x'.repeat(100) } });
      const files = fs.readdirSync(path.join(d, 'logs')).sort();
      assert.deepEqual(files, ['daemon.log', 'daemon.log.1', 'daemon.log.2']);
      let total = 0;
      for (const f of files) { const n = fs.statSync(path.join(d, 'logs', f)).size; assert.ok(n <= 4096, `${f} is ${n}`); total += n; }
      assert.ok(total <= 3 * 4096);
      assert.ok(log.recent(500).length <= 200, 'the in-memory ring is bounded too');
      const newest = fs.readFileSync(path.join(d, 'logs', 'daemon.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      assert.equal(newest.at(-1).meta.i, 599, 'the newest event is kept');
      assert.equal(log.writeFailures, 0);
    } finally { fs.rmSync(d, { recursive: true, force: true }); }
  });

  it('an oversized event is truncated to a bounded line, and a failing disk never throws into the request path', () => {
    const d = tmp();
    try {
      const log = new DiagnosticLog({ dir: path.join(d, 'logs') });
      const meta = {};
      for (let i = 0; i < 40; i += 1) meta[`k${i}`] = 'v'.repeat(300);
      log.warn('DAEMON', 'big', 'BIG_EVENT', { meta });
      for (const line of fs.readFileSync(path.join(d, 'logs', 'daemon.log'), 'utf8').trim().split('\n')) assert.ok(Buffer.byteLength(line) <= 2048);
      const broken = new DiagnosticLog({ dir: path.join(d, 'logs', 'daemon.log', 'not-a-dir') });
      assert.doesNotThrow(() => broken.error('DAEMON', 'x', 'X'));
      assert.ok(broken.writeFailures > 0);
      assert.equal(broken.recent(5).length, 1, 'the in-memory record survives a disk failure');
    } finally { fs.rmSync(d, { recursive: true, force: true }); }
  });

  it('redaction removes secrets, codes, prompts, conversation text, bearer strings, long tokens and filesystem paths', () => {
    const m = redactMeta({
      code: 'PAIRCODE1234567890', approvalCode: 'APPROVE12345', bearerToken: 'tok', token: 'tok', authorization: 'Bearer abc', prompt: 'private prompt', text: 'conversation text', password: 'pw',
      note: 'failed at C:\\Users\\someone\\proj\\file.txt then /home/someone/x and Bearer abcdefghijklmnop',
      blob: 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCd', runId: 'run.abc123', corr: 'corr.AbCdEfGhIjKlMnOp', sha: 'a'.repeat(64), n: 5, ok: true, nested: { a: 1 },
    });
    for (const k of ['code', 'approvalCode', 'bearerToken', 'token', 'authorization', 'prompt', 'text', 'password']) assert.equal(m[k], '[REDACTED]', k);
    assert.equal(m.note.includes('someone'), false);
    assert.equal(m.note.includes('abcdefghijklmnop'), false);
    assert.match(m.note, /<path>/);
    assert.equal(m.blob, '[REDACTED]');
    assert.equal(m.runId, 'run.abc123');
    assert.equal(m.corr, 'corr.AbCdEfGhIjKlMnOp');
    assert.equal(m.sha, 'a'.repeat(64));
    assert.equal(m.nested, '[OBJECT]');
    assert.ok(redactText('y'.repeat(1000)).length <= 201);
    const e = makeDiagEvent({ level: 'INFO', component: 'DAEMON', operation: 'a b/c<d>', event: 'X Y', correlationId: 'not-a-corr-id', meta: { token: 'zzz' } });
    assert.equal(e.correlationId, undefined);
    assert.equal(e.operation, 'a b/c_d_');
    assert.equal(e.meta.token, '[REDACTED]');
  });

  it('operator console `diag [count] [correlation-id]` shows redacted recent events only (no authority, bounded arguments)', async () => {
    const lines = [];
    const calls = [];
    const input = new PassThrough(); const output = new PassThrough();
    let transcript = '';
    output.on('data', (d) => { transcript += d.toString('utf8'); });
    const con = createOperatorConsole({
      input, output, allowInjectedTestStreams: true,
      actions: {
        issuePairingCodeForExtension() { throw new Error('unused'); }, grantVerifiedOperation() { throw new Error('unused'); }, revokeOperationGrant() { throw new Error('unused'); }, issuePendingRunApproval() { throw new Error('unused'); },
        recentDiagnostics: (n, c) => { calls.push([n, c]); return lines.length ? lines : ['2026-01-01T00:00:00.000Z WARN AUTH/pairing.complete PAIRING_DENIED outcome=DENIED corr=corr.AbCdEfGhIjKlMnOp internalReason=USED']; },
      },
    });
    void con.run();
    const tick = () => new Promise((r) => setImmediate(r));
    for (const l of ['diag\n', 'diag 5 corr.AbCdEfGhIjKlMnOp\n', 'diag 0\n', 'diag 999\n', 'diag 5 notacorrelationid\n']) { input.write(l); await tick(); await tick(); }
    assert.deepEqual(calls, [[20, undefined], [5, 'corr.AbCdEfGhIjKlMnOp']]);
    assert.match(transcript, /DIAG .*PAIRING_DENIED.*internalReason=USED/);
    assert.equal((transcript.match(/ERR BAD_ARGUMENT/g) ?? []).length, 3);
    con.close();
  });
});
