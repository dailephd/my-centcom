import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';

/**
 * SW-037 POST /v1/runs/:runId/status: live loopback Fastify + real SQLite. Read-only, extension-Origin
 * bound, indistinguishable for foreign and unknown runs, and identical in meaning to the preserved GET.
 * Origin is set by hand here because Node is not a browser; the real-Chromium proof is the .probe suite.
 */

const BASE = resolve('.switchyard-dev/cache/sw037');
const O1 = 'chrome-extension://' + 'a'.repeat(32);
const O2 = 'chrome-extension://' + 'b'.repeat(32);
const PLUGIN = 'plugin.b02-neutral';
const OP = 'op.read';
const clock = { now: Date.now() };
const resolver = createOperationCatalog([{ pluginId: PLUGIN, operationId: OP, effectClass: 'read', verified: true }]).resolve;

let dir, repo, dbFile, ledger, authority, coordinator, app, base, seq = 0;
const S = {};
const childHandles = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

function call(method, path, { headers = {}, body, raw, contentType = 'application/json' } = {}) {
  return new Promise((res, rej) => {
    const u = new URL(base);
    const payload = raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined;
    const h = { ...headers };
    if (payload !== undefined) { h['content-type'] = contentType; h['content-length'] = Buffer.byteLength(payload); }
    const r = http.request({ host: u.hostname, port: u.port, path, method, headers: h }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json; try { json = JSON.parse(text); } catch { /* not json */ }
        res({ status: resp.statusCode, headers: resp.headers, text, json });
      });
    });
    r.on('error', rej);
    if (payload !== undefined) r.write(payload);
    r.end();
  });
}

const hdr = (origin = O1, token = S.t1) => {
  const h = {};
  if (origin !== null) h.origin = origin;
  if (token !== null) h.authorization = 'Bearer ' + token;
  return h;
};
const statusPost = (runId, over = {}) => call('POST', `/v1/runs/${runId}/status`, { headers: hdr(), body: { schemaVersion: 1 }, ...over });
const statusGet = (runId, headers = hdr()) => call('GET', `/v1/runs/${runId}`, { headers });

/** Whole-database fingerprint: any write by a status call changes it. */
function dump() {
  const db = new DatabaseSync(dbFile, { readOnly: true });
  try {
    const out = {};
    for (const t of ['projects', 'principals', 'grants', 'pairing_challenges', 'run_intents', 'run_events', 'approval_challenges']) {
      out[t] = db.prepare(`SELECT * FROM ${t} ORDER BY rowid`).all().map((r) => ({ ...r }));
    }
    return JSON.stringify(out);
  } finally { db.close(); }
}
function rawQuery(sql, ...args) {
  const db = new DatabaseSync(dbFile, { readOnly: true });
  try { return db.prepare(sql).all(...args).map((r) => ({ ...r })); } finally { db.close(); }
}
const states = (runId) => rawQuery('SELECT state s FROM run_events WHERE run_id=? ORDER BY sequence_no', runId).map((e) => e.s);

async function startSecure() {
  ledger = new SqliteLedger(dbFile);
  authority = new PairedAuthority({ ledger, now: () => clock.now, resolveVerifiedOperationEffect: resolver });
  coordinator = new DurableIntentCoordinator(ledger, () => clock.now, authority);
  coordinator.recoverOnStartup();
  app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger } });
  await app.listen({ host: '127.0.0.1', port: 0 });
  base = 'http://127.0.0.1:' + app.server.address().port;
}
async function stopSecure() { try { await app.close(); } finally { ledger.close(); } }

async function pairPrincipal(origin) {
  const ch = authority.issuePairingChallenge(origin);
  const r = await call('POST', '/v1/pairing/complete', { headers: { origin }, body: { schemaVersion: 1, challengeId: ch.challengeId, code: ch.code } });
  assert.equal(r.status, 200);
  return { token: r.json.bearerToken, principalId: r.json.principalId };
}
function newRun(principalId) {
  seq += 1;
  return coordinator.prepareIntent(principalId, {
    schemaVersion: 1, requestId: 'req.' + seq, projectId: 'project.main', pluginId: PLUGIN, operationId: OP,
    idempotencyKey: 'idem.' + seq, params: { prompt: 'SECRET_PROMPT_TEXT\n```\ncode\n```\n' },
    requestedAt: new Date(clock.now).toISOString(), requiresUserApproval: true,
  }).runId;
}

before(async () => {
  mkdirSync(BASE, { recursive: true });
  dir = join(BASE, 'status-' + randomBytes(6).toString('hex'));
  mkdirSync(dir);
  writeFileSync(join(dir, '.sw037-owner'), 'owned by SW-037 b02-status-post.test.mjs\n', { flag: 'wx' });
  repo = join(dir, 'repo');
  mkdirSync(join(repo, '.git'), { recursive: true }); // C03 only requires a .git entry at the root
  dbFile = join(dir, 'ledger.db');
  await startSecure();
  authority.registerApprovedProject('project.main', repo);
  const a = await pairPrincipal(O1); S.t1 = a.token; S.p1 = a.principalId;
  const b = await pairPrincipal(O2); S.t2 = b.token; S.p2 = b.principalId;
  S.grant = authority.grantOperation(S.p1, 'project.main', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
  authority.grantOperation(S.p2, 'project.main', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
});

after(async () => {
  try { await stopSecure(); } catch { /* already stopped */ }
  if (dir && existsSync(join(dir, '.sw037-owner'))) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-037 POST /v1/runs/:runId/status (live HTTP + SQLite)', () => {
  it('returns exactly what the preserved GET returns for pending, QUEUED and CANCELLED, with no events, writes or children', async () => {
    const handles = childHandles();
    const runId = newRun(S.p1);
    S.run = runId;
    const check = async (expected) => {
      const before = dump();
      const post = await statusPost(runId);
      const get = await statusGet(runId);
      assert.equal(post.status, 200);
      assert.equal(post.headers['cache-control'], 'no-store');
      assert.deepEqual(post.json, get.json, 'POST and GET bodies are identical');
      assert.equal(post.text, get.text);
      assert.equal(post.json.lifecycleState, expected);
      assert.deepEqual(Object.keys(post.json).sort(), ['createdAt', 'lifecycleState', 'runId', 'schemaVersion', 'updatedAt']);
      for (let i = 0; i < 5; i += 1) assert.equal((await statusPost(runId)).text, post.text);
      assert.equal(dump(), before, 'status lookups changed no table');
      for (const leak of ['SECRET_PROMPT_TEXT', S.t1, 'sha', 'consumed', 'ledger.db']) assert.equal(post.text.includes(leak), false, leak);
    };
    await check('AWAITING_USER_APPROVAL');

    const proof = authority.issueLocalApprovalChallenge({ principalId: S.p1, runId });
    const proofRowBefore = rawQuery('SELECT consumed_at c FROM approval_challenges WHERE approval_id=?', proof.approvalId)[0].c;
    assert.equal(proofRowBefore, null);
    await check('AWAITING_USER_APPROVAL');
    assert.equal(rawQuery('SELECT consumed_at c FROM approval_challenges WHERE approval_id=?', proof.approvalId)[0].c, null, 'status never consumes a proof');
    const ap = await call('POST', `/v1/runs/${runId}/approve`, { headers: hdr(), body: { schemaVersion: 1, approvalId: proof.approvalId, approvalCode: proof.approvalCode } });
    assert.equal(ap.status, 200);
    await check('QUEUED');
    const cn = await call('POST', `/v1/runs/${runId}/cancel`, { headers: hdr(), body: { schemaVersion: 1, reason: 'status contract test' } });
    assert.equal(cn.status, 200);
    await check('CANCELLED');
    assert.deepEqual(states(runId), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
    assert.equal(childHandles(), handles, 'no process was started');
  });

  it('survives a restart: same bearer, same ledger, same status', async () => {
    const before = dump();
    await stopSecure();
    await startSecure();
    assert.equal(dump(), before);
    const post = await statusPost(S.run);
    assert.equal(post.status, 200);
    assert.equal(post.json.lifecycleState, 'CANCELLED');
    assert.equal(dump(), before);
  });

  it('keeps original-principal status after grant revocation, as the GET does', async () => {
    const runId = newRun(S.p1);
    assert.equal(authority.revokeGrant(S.grant), true);
    const before = dump();
    const post = await statusPost(runId);
    const get = await statusGet(runId);
    assert.equal(post.status, 200);
    assert.equal(post.text, get.text);
    assert.equal(dump(), before);
  });

  it('requires one exact valid extension Origin on every POST; GET keeps requiring it too', async () => {
    const before = dump();
    for (const origin of [null, 'null', O2, 'https://chatgpt.com', 'chrome-extension://' + 'a'.repeat(31), O1 + '/', O1 + 'x', 'chrome-extension://' + 'A'.repeat(32), '']) {
      const h = hdr(origin === '' ? null : origin);
      if (origin === '') h.origin = '';
      const r = await statusPost(S.run, { headers: h });
      assert.equal(r.status, 403, String(origin));
      assert.deepEqual(r.json, { error: { code: 'ORIGIN_DENIED' } });
      assert.equal(r.headers['cache-control'], 'no-store');
      assert.equal(r.text.includes(S.t1), false);
    }
    const g = await statusGet(S.run, hdr(null));
    assert.equal(g.status, 403, 'GET without Origin is still refused');
    assert.equal(dump(), before);
  });

  it('refuses missing, malformed, wrong, revoked and expired bearers without touching state', async () => {
    for (const headers of [hdr(O1, null), { origin: O1, authorization: 'Basic abc' }, { origin: O1, authorization: 'Bearer ' }, hdr(O1, 'not-a-token'), hdr(O1, S.t1 + 'x'), hdr(O1, S.t2)]) {
      const r = await statusPost(S.run, { headers });
      assert.ok(r.status === 401 || r.status === 403, r.status + ' ' + r.text);
      assert.equal(r.text.includes('lifecycleState'), false);
    }
    assert.equal((await statusPost(S.run, { headers: hdr(O1, S.t2) })).status, 403, 'a valid token with the wrong origin is an origin denial');
    // revoked principal
    const extra = await pairPrincipal(O1);
    assert.equal(authority.revokePrincipal(extra.principalId), true);
    assert.equal((await statusPost(S.run, { headers: hdr(O1, extra.token) })).status, 401);
    // expired bearer (injected clock moved past 24 h; restored afterwards)
    const saved = clock.now;
    clock.now += 25 * 3600e3;
    assert.equal((await statusPost(S.run)).status, 401);
    clock.now = saved;
    assert.equal((await statusPost(S.run)).status, 200);
    // the only write in this test is the extra pairing's principal row; no run or event changed
    assert.equal(states(S.run).length, 5);
  });

  it('makes a foreign run and an unknown run byte-identical 404s and never reveals state', async () => {
    const mine = newRun(S.p1);
    const before = dump();
    const asOther = await statusPost(mine, { headers: hdr(O2, S.t2) });
    const unknown = await statusPost('run.' + '0'.repeat(32), { headers: hdr(O2, S.t2) });
    assert.equal(asOther.status, 404);
    assert.equal(asOther.text, unknown.text);
    assert.deepEqual(asOther.json, { error: { code: 'NOT_FOUND' } });
    assert.equal(asOther.headers['cache-control'], 'no-store');
    assert.equal(dump(), before);
  });

  it('rejects malformed paths, bodies, versions, extra keys, content types and oversize bodies with sanitized errors', async () => {
    const before = dump();
    const cases = [
      ['malformed JSON', { raw: '{"schemaVersion":' }, 400],
      ['empty body', { raw: '' }, 400],
      ['wrong version', { body: { schemaVersion: 2 } }, 400],
      ['string version', { body: { schemaVersion: '1' } }, 400],
      ['missing version', { body: {} }, 400],
      ['extra key', { body: { schemaVersion: 1, runId: S.run } }, 400],
      ['extra prompt key', { body: { schemaVersion: 1, includePrompt: true } }, 400],
      ['array body', { raw: '[1]' }, 400],
      ['null body', { raw: 'null' }, 400],
      ['text/plain', { raw: '{"schemaVersion":1}', contentType: 'text/plain' }, 400],
      ['form encoded', { raw: 'schemaVersion=1', contentType: 'application/x-www-form-urlencoded' }, 400],
      ['oversize', { raw: JSON.stringify({ schemaVersion: 1, pad: 'x'.repeat(70000) }) }, 413],
    ];
    for (const [name, over, status] of cases) {
      const r = await statusPost(S.run, over);
      assert.equal(r.status, status, name + ' ' + r.text);
      assert.equal(r.headers['cache-control'], 'no-store', name);
      assert.ok(r.json?.error?.code && /^[A-Z_]+$/.test(r.json.error.code), name);
      assert.equal(r.text.includes('SECRET_PROMPT_TEXT') || r.text.includes(S.t1), false, name);
    }
    // path guard: no traversal, no encoded separators, no query-carried token
    for (const p of ['/v1/runs/%2e%2e/status', '/v1/runs/a%2Fb/status', '/v1/runs//status', '/v1/runs/' + 'a'.repeat(300) + '/status']) {
      const r = await call('POST', p, { headers: hdr(), body: { schemaVersion: 1 } });
      assert.ok([400, 404, 414].includes(r.status), p.slice(0, 40) + ' ' + r.status);
      assert.equal(r.text.includes('lifecycleState'), false);
    }
    const viaQuery = await call('POST', `/v1/runs/${S.run}/status?token=${S.t1}`, { headers: hdr(O1, null), body: { schemaVersion: 1 } });
    assert.equal(viaQuery.status, 401, 'a token in the query string is never accepted');
    assert.equal(dump(), before);
  });

  it('answers OPTIONS safely: well-formed extension origins get the same empty 204, others 403, never a wildcard', async () => {
    const a = await call('OPTIONS', `/v1/runs/${S.run}/status`, { headers: { origin: O1 } });
    const b = await call('OPTIONS', `/v1/runs/${S.run}/status`, { headers: { origin: 'chrome-extension://' + 'p'.repeat(32) } });
    for (const r of [a, b]) {
      assert.equal(r.status, 204);
      assert.equal(r.text, '');
      assert.equal(r.headers['access-control-allow-methods'], 'POST');
      assert.notEqual(r.headers['access-control-allow-origin'], '*');
    }
    assert.equal(a.headers['access-control-allow-origin'], O1);
    for (const origin of [undefined, 'null', 'https://evil.example', O1 + '/x']) {
      const r = await call('OPTIONS', `/v1/runs/${S.run}/status`, { headers: origin === undefined ? {} : { origin } });
      assert.equal(r.status, 403);
      assert.equal(r.headers['access-control-allow-origin'], undefined);
    }
  });

  it('adds exactly one route to the secure surface and exposes no proof-minting or mutation path', async () => {
    const routes = app.printRoutes({ commonPrefix: false });
    assert.match(routes, /\/status \(OPTIONS, POST\)/);
    assert.match(routes, /\/v1\/runs\/:runId \(OPTIONS, GET, HEAD\)/, 'the original GET route is preserved');
    for (const forbidden of ['challenge', 'issue', 'grant', 'dispatch', 'exec']) {
      assert.equal(new RegExp(`/v1/\\S*${forbidden}`, 'i').test(routes), false, forbidden);
    }
    const d = await call('POST', '/v1/dispatch', { headers: hdr(), body: {} });
    assert.equal(d.status, 404);
  });
});
