import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { SqliteLedger, sha256Hex } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';

const BASE = resolve('.switchyard-dev/cache/sw032-b02');
const O1 = 'chrome-extension://' + 'a'.repeat(32);
const O2 = 'chrome-extension://' + 'b'.repeat(32);
const O3 = 'chrome-extension://' + 'c'.repeat(32);
const PLUGIN = 'plugin.b02-neutral';
const clock = { now: Date.now() };

/** Trusted resolver: the only source of effect classification. Unlisted operations are unknown. */
const DEFS = {
  'op.read': { effectClass: 'read', verified: true },
  'op.write': { effectClass: 'write_project', verified: true },
  'op.unverified': { effectClass: 'read', verified: false },
  'op.noconfirm': { effectClass: 'read', verified: true },
  'op.expiring': { effectClass: 'read', verified: true },
  'op.revoked': { effectClass: 'read', verified: true },
};
const resolver = ({ pluginId, operationId }) => (pluginId === PLUGIN ? DEFS[operationId] : undefined);

let dir, repo, repo2, dbFile, ledger, authority, coordinator, app, base, seq = 0;
const S = {};

const childHandles = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

function call(method, path, { headers = {}, body, raw } = {}) {
  return new Promise((res, rej) => {
    const u = new URL(base);
    const payload = raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined;
    const h = { ...headers };
    if (payload !== undefined) { h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(payload); }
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
const prepBody = (over = {}) => {
  seq += 1;
  return {
    schemaVersion: 1, requestId: 'req.' + seq, projectId: 'project.main', pluginId: PLUGIN, operationId: 'op.read',
    idempotencyKey: 'idem.' + seq, params: { prompt: 'do the thing\n```\ncode\n```\n' },
    requestedAt: new Date().toISOString(), requiresUserApproval: true, ...over,
  };
};
const approveBody = (a) => ({ schemaVersion: 1, approvalId: a.approvalId, approvalCode: a.approvalCode });
const cancelBody = (reason = 'user changed their mind') => ({ schemaVersion: 1, reason });

function rawQuery(sql, ...args) {
  const db = new DatabaseSync(dbFile, { readOnly: true });
  try { return db.prepare(sql).all(...args); } finally { db.close(); }
}
function rawExec(sql, ...args) {
  const db = new DatabaseSync(dbFile);
  try { db.prepare(sql).run(...args); } finally { db.close(); }
}
const events = (runId) => rawQuery('SELECT sequence_no n, state s, reason r FROM run_events WHERE run_id=? ORDER BY sequence_no', runId);
const states = (runId) => events(runId).map((e) => e.s);
const gapFree = (runId) => events(runId).every((e, i) => e.n === i + 1);
const counts = () => ({ runs: rawQuery('SELECT COUNT(*) n FROM run_intents')[0].n, events: rawQuery('SELECT COUNT(*) n FROM run_events')[0].n });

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
async function newRun(over = {}) {
  const r = await call('POST', '/v1/runs/prepare', { headers: hdr(), body: prepBody(over) });
  assert.equal(r.status, 202, 'prepare ' + r.text);
  return r.json.runId;
}
const issue = (runId, principalId = S.p1) => authority.issueLocalApprovalChallenge({ principalId, runId });
const approve = (runId, a, h = hdr()) => call('POST', `/v1/runs/${runId}/approve`, { headers: h, body: approveBody(a) });
const cancel = (runId, h = hdr(), body = cancelBody()) => call('POST', `/v1/runs/${runId}/cancel`, { headers: h, body });

before(async () => {
  mkdirSync(BASE, { recursive: true });
  dir = join(BASE, 'e2e-' + randomBytes(6).toString('hex'));
  mkdirSync(dir);
  writeFileSync(join(dir, '.sw032-owner'), 'owned by SW-032 b02-approval-cancel.test.mjs\n', { flag: 'wx' });
  for (const name of ['main', 'other']) {
    const p = join(dir, 'repo-' + name);
    mkdirSync(p);
    const git = (...a) => execFileSync('git', a, { cwd: p, windowsHide: true, stdio: 'ignore' });
    git('init'); git('config', '--local', 'user.name', 'sw032'); git('config', '--local', 'user.email', 'sw032@example.invalid');
    if (name === 'main') repo = p; else repo2 = p;
  }
  dbFile = join(dir, 'ledger.db');
  await startSecure();
  authority.registerApprovedProject('project.main', repo);
  authority.registerApprovedProject('project.other', repo2);
  const a = await pairPrincipal(O1); S.t1 = a.token; S.p1 = a.principalId;
  const b = await pairPrincipal(O2); S.t2 = b.token; S.p2 = b.principalId;
  const c = await pairPrincipal(O3); S.t3 = c.token; S.p3 = c.principalId;
  const in1h = new Date(clock.now + 3600e3);
  for (const op of ['op.read', 'op.unverified', 'op.revoked']) authority.grantOperation(S.p1, 'project.main', PLUGIN, op, 'read', in1h);
  authority.grantOperation(S.p1, 'project.main', PLUGIN, 'op.write', 'write_project', in1h);
  authority.grantOperation(S.p1, 'project.main', PLUGIN, 'op.unknown', 'read', in1h);
  authority.grantOperation(S.p1, 'project.main', PLUGIN, 'op.noconfirm', 'read', in1h, false);
  authority.grantOperation(S.p1, 'project.main', PLUGIN, 'op.expiring', 'read', new Date(clock.now + 30e3));
  authority.grantOperation(S.p3, 'project.main', PLUGIN, 'op.read', 'read', in1h);
  rawExec('UPDATE principals SET enabled = 0 WHERE principal_id = ?', S.p3);
});
after(async () => {
  try { await stopSecure(); } catch { /* already closed */ }
  if (dir && existsSync(join(dir, '.sw032-owner'))) rmSync(dir, { recursive: true, force: true });
});

describe('SW-032 effect and grant authority fails closed', () => {
  it('the authority cannot be constructed without a trusted resolver', () => {
    assert.throws(() => new PairedAuthority({ ledger }), /RESOLVER_REQUIRED/);
    assert.throws(() => new PairedAuthority({ ledger, resolveVerifiedOperationEffect: undefined }), /RESOLVER_REQUIRED/);
  });

  it('prepare is denied before any run or event exists for every authorization failure', async () => {
    const before = counts();
    const h = hdr();
    const deny = async (over, status, label, headers = h) =>
      assert.equal((await call('POST', '/v1/runs/prepare', { headers, body: prepBody(over) })).status, status, label);
    await deny({ operationId: 'op.unknown' }, 403, 'granted but no trusted definition');
    await deny({ pluginId: 'plugin.other' }, 403, 'unknown plugin');
    await deny({ operationId: 'op.nope' }, 403, 'unknown operation');
    await deny({ operationId: 'op.write' }, 403, 'verified non-read effect');
    await deny({ operationId: 'op.unverified' }, 403, 'definition not verified');
    await deny({ operationId: 'op.noconfirm' }, 403, 'stored requires_confirmation=false despite requiresUserApproval=true');
    await deny({ projectId: 'project.other' }, 403, 'wrong project');
    await deny({}, 403, 'principal without a grant', hdr(O2, S.t2));
    await deny({}, 401, 'disabled principal', hdr(O3, S.t3));
    await deny({ effectClass: 'read' }, 400, 'forged effectClass');
    await deny({ requestedEffectClass: 'read' }, 400, 'forged requestedEffectClass');
    await deny({ argv: ['calc'] }, 400, 'forged argv');
    await deny({ params: { prompt: 'x', shell: 'cmd /c calc' } }, 400, 'forged shell in params');
    rawExec("DELETE FROM grants WHERE operation_id = 'op.read' AND principal_id = ?", S.p1); // revoke
    await deny({}, 403, 'revoked grant');
    authority.grantOperation(S.p1, 'project.main', PLUGIN, 'op.read', 'read', new Date(clock.now + 3600e3)); // restore
    const t = clock.now; clock.now = t + 60e3;
    await deny({ operationId: 'op.expiring' }, 403, 'expired grant');
    clock.now = t;
    assert.deepEqual(counts(), before, 'no run and no event was created');
  });
});

describe('SW-032 trusted one-time approval -> durable QUEUED (no launch)', () => {
  it('there is no HTTP route that mints an approval challenge', async () => {
    const runId = await newRun();
    for (const path of [`/v1/runs/${runId}/challenge`, `/v1/runs/${runId}/approval`, '/v1/approvals', '/v1/approvals/issue']) {
      assert.equal((await call('POST', path, { headers: hdr(), body: {} })).status, 404, path);
    }
    assert.throws(() => authority.issueLocalApprovalChallenge({ principalId: S.p2, runId }), /APPROVAL_RUN_NOT_FOUND/);
  });

  it('valid proof -> 200 QUEUED with exactly one new event; replay is a duplicate; restart keeps QUEUED; nothing launches', async () => {
    const handles = childHandles();
    const runId = await newRun();
    S.queued = runId;
    const a = issue(runId);
    const stored = rawQuery('SELECT * FROM approval_challenges WHERE approval_id=?', a.approvalId)[0];
    assert.equal(stored.code_sha256, sha256Hex(a.approvalCode), 'only the digest is stored');
    assert.ok(!JSON.stringify(stored).includes(a.approvalCode));
    assert.equal(Date.parse(stored.expires_at) - Date.parse(stored.created_at), 60000);
    const r = await approve(runId, a);
    assert.equal(r.status, 200);
    assert.deepEqual([r.json.lifecycleState, r.json.duplicate], ['QUEUED', false]);
    assert.ok(!r.text.includes(a.approvalCode));
    assert.deepEqual(states(runId), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);
    assert.equal(events(runId)[2].r, 'TRUSTED_LOCAL_CHALLENGE');
    assert.ok(gapFree(runId));
    assert.notEqual(rawQuery('SELECT consumed_at c FROM approval_challenges WHERE approval_id=?', a.approvalId)[0].c, null);
    // exact replay: duplicate, no new event
    const again = await approve(runId, a);
    assert.equal(again.status, 200);
    assert.equal(again.json.duplicate, true);
    assert.equal(events(runId).length, 3);
    // altered code on a queued run conflicts and never changes anything
    assert.equal((await approve(runId, { ...a, approvalCode: a.approvalCode + 'x' })).status, 409);
    // restart: still QUEUED, not launched, proof still consumed exactly once
    await stopSecure();
    await startSecure();
    const st = await call('GET', '/v1/runs/' + runId, { headers: hdr() });
    assert.equal(st.json.lifecycleState, 'QUEUED');
    assert.equal((await approve(runId, a)).json.duplicate, true);
    assert.equal(events(runId).length, 3);
    assert.equal(childHandles(), handles, 'no child process handle');
  });

  it('every invalid proof or caller is denied without a queue event', async () => {
    const check = async (label, fn, status) => {
      const runId = await newRun();
      const a = issue(runId);
      const r = await fn(runId, a);
      assert.equal(r.status, status, label + ' -> ' + r.text);
      assert.deepEqual(states(runId), ['CREATED', 'AWAITING_USER_APPROVAL'], label + ' left the run pending');
      assert.ok(!r.text.includes(a.approvalCode));
    };
    await check('altered code', (id, a) => approve(id, { ...a, approvalCode: 'A'.repeat(43) }), 403);
    await check('unknown approval id', (id, a) => approve(id, { ...a, approvalId: 'appr.unknown-unknown-unknown' }), 403);
    await check('missing fields', (id) => call('POST', `/v1/runs/${id}/approve`, { headers: hdr(), body: { schemaVersion: 1 } }), 400);
    await check('extra key', (id, a) => call('POST', `/v1/runs/${id}/approve`, { headers: hdr(), body: { ...approveBody(a), approved: true } }), 400);
    await check('request approval flag is not a decision', (id) => call('POST', `/v1/runs/${id}/approve`, { headers: hdr(), body: { schemaVersion: 1, approved: true, requiresUserApproval: true } }), 400);
    await check('wrong Origin', (id, a) => approve(id, a, hdr(O2)), 403);
    await check('missing Origin', (id, a) => approve(id, a, hdr(null)), 403);
    await check('missing bearer', (id, a) => approve(id, a, hdr(O1, null)), 401);
    await check('bad bearer', (id, a) => approve(id, a, hdr(O1, 'nope')), 401);
    await check('other principal presents the proof', (id, a) => approve(id, a, hdr(O2, S.t2)), 404);
    await check('oversize body is rejected before the ledger', (id, a) => call('POST', `/v1/runs/${id}/approve`, { headers: hdr(), raw: JSON.stringify({ ...approveBody(a), pad: 'x'.repeat(70000) }) }), 413);
    await check('malformed JSON', (id) => call('POST', `/v1/runs/${id}/approve`, { headers: hdr(), raw: '{bad' }), 400);
    await check('expired challenge', (id, a) => { const t = clock.now; clock.now = t + 61e3; return approve(id, a).finally(() => { clock.now = t; }); }, 403);
    await check('expired bearer', (id, a) => { const t = clock.now; clock.now = t + 25 * 3600e3; return approve(id, a).finally(() => { clock.now = t; }); }, 401);
    await check('grant revoked after issue', async (id, a) => { rawExec("UPDATE grants SET expires_at = '2000-01-01T00:00:00.000Z' WHERE operation_id='op.read' AND principal_id=?", S.p1); try { return await approve(id, a); } finally { rawExec("UPDATE grants SET expires_at = ? WHERE operation_id='op.read' AND principal_id=?", new Date(clock.now + 3600e3).toISOString(), S.p1); } }, 403);
    await check('stored requires_confirmation turned off after issue', async (id, a) => { rawExec("UPDATE grants SET requires_confirmation = 0 WHERE operation_id='op.read' AND principal_id=?", S.p1); try { return await approve(id, a); } finally { rawExec("UPDATE grants SET requires_confirmation = 1 WHERE operation_id='op.read' AND principal_id=?", S.p1); } }, 403);
    await check('run fingerprint changed after issue', async (id, a) => { const orig = rawQuery('SELECT request_fingerprint f FROM run_intents WHERE run_id=?', id)[0].f; rawExec('UPDATE run_intents SET request_fingerprint=? WHERE run_id=?', sha256Hex('tampered'), id); try { return await approve(id, a); } finally { rawExec('UPDATE run_intents SET request_fingerprint=? WHERE run_id=?', orig, id); } }, 403);
    // proof for run A cannot approve run B
    const runA = await newRun(); const runB = await newRun();
    const aA = issue(runA);
    assert.equal((await approve(runB, aA)).status, 403);
    assert.deepEqual(states(runB), ['CREATED', 'AWAITING_USER_APPROVAL']);
    // pre-cancelled run
    const pre = await newRun(); const aPre = issue(pre);
    assert.equal((await cancel(pre)).status, 200);
    assert.equal((await approve(pre, aPre)).status, 409);
    assert.deepEqual(states(pre), ['CREATED', 'AWAITING_USER_APPROVAL', 'CANCELLED']);
    // an unrelated principal gets the same 404 body for a real run and an unknown run
    const real = await approve(runB, aA, hdr(O2, S.t2));
    const unknown = await approve('run.does-not-exist', aA, hdr(O2, S.t2));
    assert.equal(real.status, 404);
    assert.equal(real.text, unknown.text);
  });

  it('trusted issuance itself fails closed for non-pending, unauthorized or revoked cases', async () => {
    assert.throws(() => issue(S.queued), /APPROVAL_RUN_NOT_PENDING/);
    const runId = await newRun();
    rawExec("UPDATE grants SET expires_at = '2000-01-01T00:00:00.000Z' WHERE operation_id='op.read' AND principal_id=?", S.p1);
    try { assert.throws(() => issue(runId), /APPROVAL_NOT_AUTHORIZED/); } finally {
      rawExec("UPDATE grants SET expires_at = ? WHERE operation_id='op.read' AND principal_id=?", new Date(clock.now + 3600e3).toISOString(), S.p1);
    }
  });
});

describe('SW-032 cancellation without launch', () => {
  it('pending -> CANCELLED (one event); duplicate adds none; approval afterwards is denied', async () => {
    const runId = await newRun();
    const a = issue(runId);
    const r = await cancel(runId);
    assert.equal(r.status, 200);
    assert.deepEqual([r.json.lifecycleState, r.json.duplicate], ['CANCELLED', false]);
    assert.ok(!r.text.includes('changed their mind'), 'reason is not echoed');
    assert.deepEqual(states(runId), ['CREATED', 'AWAITING_USER_APPROVAL', 'CANCELLED']);
    assert.equal((await cancel(runId)).json.duplicate, true);
    assert.equal(events(runId).length, 3);
    assert.equal((await approve(runId, a)).status, 409);
    assert.equal(events(runId).length, 3);
    assert.ok(!JSON.stringify(rawQuery('SELECT * FROM run_events WHERE run_id=?', runId)).includes('changed their mind'));
  });

  it('queued -> CANCEL_REQUESTED -> CANCELLED with two ordered events and no process termination claim', async () => {
    const handles = childHandles();
    const runId = await newRun();
    assert.equal((await approve(runId, issue(runId))).status, 200);
    const r = await cancel(runId);
    assert.equal(r.status, 200);
    assert.deepEqual(states(runId), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
    assert.ok(gapFree(runId));
    assert.equal(events(runId)[4].r, 'CANCELLED_NO_PROCESS_STARTED');
    assert.ok(!('processTerminated' in r.json));
    assert.equal((await cancel(runId)).json.duplicate, true);
    assert.equal(events(runId).length, 5);
    assert.equal(childHandles(), handles);
  });

  it('SW-033: the authenticated owner can cancel pending and queued runs after the grant is revoked; fresh prepare and approval stay blocked', async () => {
    const regrant = () => authority.grantOperation(S.p1, 'project.main', PLUGIN, 'op.read', 'read', new Date(clock.now + 3600e3));
    const revoke = () => rawExec("DELETE FROM grants WHERE operation_id = 'op.read' AND principal_id = ?", S.p1);
    const pending = await newRun();
    const pendingProof = issue(pending);
    const queued = await newRun();
    assert.equal((await approve(queued, issue(queued))).status, 200);
    revoke();
    try {
      assert.equal((await call('POST', '/v1/runs/prepare', { headers: hdr(), body: prepBody() })).status, 403, 'fresh prepare blocked');
      const blocked = await approve(pending, pendingProof);
      assert.equal(blocked.status, 403, 'approval blocked by revoked grant');
      assert.deepEqual(states(pending), ['CREATED', 'AWAITING_USER_APPROVAL']);
      // identity checks still apply to cancel even though the grant is gone
      assert.equal((await cancel(pending, hdr(O1, null))).status, 401);
      assert.equal((await cancel(pending, hdr(O2))).status, 403);
      assert.equal((await cancel(pending, hdr(O2, S.t2))).status, 404);
      const t = clock.now; clock.now = t + 25 * 3600e3;
      try { assert.equal((await cancel(pending)).status, 401, 'expired bearer'); } finally { clock.now = t; }
      assert.deepEqual(states(pending), ['CREATED', 'AWAITING_USER_APPROVAL']);
      // the owner can still stop its own pending and queued work
      const c1 = await cancel(pending);
      assert.deepEqual([c1.status, c1.json.lifecycleState], [200, 'CANCELLED']);
      assert.deepEqual(states(pending), ['CREATED', 'AWAITING_USER_APPROVAL', 'CANCELLED']);
      const c2 = await cancel(queued);
      assert.deepEqual([c2.status, c2.json.lifecycleState], [200, 'CANCELLED']);
      assert.deepEqual(states(queued), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
      assert.ok(!('processTerminated' in c2.json));
    } finally {
      regrant();
    }
  });

  it('cancel validation, uniform 404 and fail-closed states', async () => {
    const runId = await newRun();
    for (const body of [{ schemaVersion: 1 }, { schemaVersion: 1, reason: '   ' }, { schemaVersion: 1, reason: 'x'.repeat(129) }, { schemaVersion: 1, reason: 'ok', extra: 1 }]) {
      assert.equal((await cancel(runId, hdr(), body)).status, 400);
    }
    assert.equal((await cancel(runId, hdr(O1, null))).status, 401);
    assert.equal((await cancel(runId, hdr(O2))).status, 403);
    const other = await cancel(runId, hdr(O2, S.t2));
    const unknown = await cancel('run.does-not-exist', hdr(O2, S.t2));
    assert.equal(other.status, 404);
    assert.equal(other.text, unknown.text);
    assert.deepEqual(states(runId), ['CREATED', 'AWAITING_USER_APPROVAL']);
    // runs that may have executed are never declared cancelled
    for (const s of ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED', 'COMPLETED', 'UNKNOWN']) {
      const id = 'run.seed-cancel-' + s;
      const db = new DatabaseSync(dbFile);
      try {
        db.exec('PRAGMA foreign_keys=ON');
        db.prepare('INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').run(id, S.p1, 'rq.' + id, 'ik.' + id, sha256Hex(id), 'project.main', PLUGIN, 'op.read', 't', s, '2026-11-05T12:00:00.000Z', '2026-11-05T12:00:00.000Z');
        db.prepare('INSERT INTO run_events VALUES (?,?,?,?,?)').run(id, 1, s, '2026-11-05T12:00:00.000Z', 'seed');
      } finally { db.close(); }
      assert.equal((await cancel(id)).status, 409, s);
      assert.equal(rawQuery('SELECT lifecycle_state s FROM run_intents WHERE run_id=?', id)[0].s, s);
      assert.equal(events(id).length, 1);
    }
  });

  it('concurrent approve and cancel serialize to exactly one valid sequence; repeated approve consumes once', async () => {
    const runId = await newRun();
    const a = issue(runId);
    const [ra, rc] = await Promise.all([approve(runId, a), cancel(runId)]);
    assert.equal(rc.status, 200);
    assert.ok(gapFree(runId));
    const s = states(runId);
    if (ra.status === 200) {
      assert.deepEqual(s, ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
    } else {
      assert.equal(ra.status, 409);
      assert.deepEqual(s, ['CREATED', 'AWAITING_USER_APPROVAL', 'CANCELLED']);
    }
    const run2 = await newRun();
    const a2 = issue(run2);
    const many = await Promise.all([1, 2, 3, 4, 5].map(() => approve(run2, a2)));
    assert.ok(many.every((m) => m.status === 200));
    assert.equal(many.filter((m) => m.json.duplicate === false).length, 1, 'exactly one non-duplicate decision');
    assert.deepEqual(states(run2), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);
  });
});

describe('SW-032 restart recovery through the shared validator', () => {
  it('uncertain states become UNKNOWN once; pending and queued survive; nothing launches', async () => {
    const seeds = ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED'];
    const db = new DatabaseSync(dbFile);
    try {
    db.exec('PRAGMA foreign_keys=ON');
    for (const s of seeds) {
      const id = 'run.seed-restart-' + s;
      db.prepare('INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').run(id, S.p1, 'rq.' + id, 'ik.' + id, sha256Hex(id), 'project.main', PLUGIN, 'op.read', 't', s, '2026-11-05T12:00:00.000Z', '2026-11-05T12:00:00.000Z');
      db.prepare('INSERT INTO run_events VALUES (?,?,?,?,?)').run(id, 1, s, '2026-11-05T12:00:00.000Z', 'seed');
    }
    } finally { db.close(); }
    const pending = await newRun();
    const queued = await newRun();
    assert.equal((await approve(queued, issue(queued))).status, 200);
    const handles = childHandles();
    await stopSecure();
    await startSecure();
    for (const s of seeds) {
      const id = 'run.seed-restart-' + s;
      assert.deepEqual(states(id), [s, 'UNKNOWN'], s);
      assert.equal(events(id)[1].r, 'RESTART_UNCERTAIN');
      assert.equal((await call('GET', '/v1/runs/' + id, { headers: hdr() })).json.lifecycleState, 'UNKNOWN');
    }
    assert.equal(coordinator.recoverOnStartup(), 0, 'second pass adds nothing');
    await stopSecure();
    await startSecure();
    for (const s of seeds) assert.equal(events('run.seed-restart-' + s).length, 2);
    assert.equal((await call('GET', '/v1/runs/' + pending, { headers: hdr() })).json.lifecycleState, 'AWAITING_USER_APPROVAL');
    assert.equal((await call('GET', '/v1/runs/' + queued, { headers: hdr() })).json.lifecycleState, 'QUEUED');
    assert.deepEqual(states(queued), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);
    assert.equal(childHandles(), handles);
  });

  it('no module on the secure path can spawn processes or runs raw SQL outside C09', () => {
    const read = (f) => readFileSync(resolve('apps/daemon/dist', f), 'utf8');
    for (const f of ['storage/sqliteLedger.js', 'projects/pairedAuthority.js', 'runs/durableIntentCoordinator.js', 'transports/http/secureRoutes.js']) {
      assert.ok(!/child_process|worker_threads|\bspawn\b|\bexecFile\b/.test(read(f)), f);
    }
    for (const f of ['projects/pairedAuthority.js', 'runs/durableIntentCoordinator.js', 'transports/http/secureRoutes.js', 'bootstrap/app.js']) {
      assert.ok(!/node:sqlite|DatabaseSync|\b(SELECT|INSERT INTO|UPDATE|DELETE FROM|PRAGMA|BEGIN IMMEDIATE)\b/.test(read(f)), f + ' must not touch SQLite');
    }
    assert.ok(!/markUncertainRunsUnknown/.test(read('storage/sqliteLedger.js')), 'old bypass method removed');
  });
});
