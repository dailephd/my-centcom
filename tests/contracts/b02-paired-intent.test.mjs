import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createDaemonApp, createM03App } from '../../apps/daemon/dist/bootstrap/app.js';
import { SqliteLedger, sha256Hex } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';

const BASE = resolve('.switchyard-dev/cache/sw031-b02');
const ORIGIN = 'chrome-extension://' + 'a'.repeat(32);
const ORIGIN2 = 'chrome-extension://' + 'b'.repeat(32);
const PROMPT = 'Implement the task:\r\n```powershell\r\nGet-Date\r\n```\n  indented Ã¼nÃ¯code âœ“\n';
const clock = { now: Date.now() };
/** Trusted test resolver: exactly one neutral read-only operation is defined; everything else is unknown. */
const neutralResolver = ({ pluginId, operationId }) =>
  pluginId === 'plugin.b02-neutral' && operationId === 'op.b02-prepare' ? { effectClass: 'read', verified: true } : undefined;

let dir, repo, dbFile, ledger, authority, coordinator, app, base;
const S = {}; // shared state across ordered tests (tokens held in memory only)

function childHandles() {
  return process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;
}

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

const auth = (origin = ORIGIN, token = S.token) => {
  const h = {};
  if (origin !== null) h.origin = origin;
  if (token !== null) h.authorization = 'Bearer ' + token;
  return h;
};
const prepBody = (over = {}) => ({
  schemaVersion: 1, requestId: 'req.1', projectId: 'project.disposable', pluginId: 'plugin.b02-neutral',
  operationId: 'op.b02-prepare', idempotencyKey: 'idem.1', params: { prompt: PROMPT },
  requestedAt: new Date().toISOString(), requiresUserApproval: true, ...over,
});

async function startSecure() {
  ledger = new SqliteLedger(dbFile);
  authority = new PairedAuthority({ ledger, now: () => clock.now, resolveVerifiedOperationEffect: neutralResolver });
  coordinator = new DurableIntentCoordinator(ledger, () => clock.now, authority);
  coordinator.recoverOnStartup();
  app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger } });
  await app.listen({ host: '127.0.0.1', port: 0 });
  base = 'http://127.0.0.1:' + app.server.address().port;
}
async function stopSecure() { try { await app.close(); } finally { ledger.close(); } }

async function pair(origin, code, challengeId) {
  return call('POST', '/v1/pairing/complete', { headers: { origin }, body: { schemaVersion: 1, challengeId, code } });
}

before(async () => {
  mkdirSync(BASE, { recursive: true });
  dir = join(BASE, 'e2e-' + randomBytes(6).toString('hex'));
  mkdirSync(dir);
  writeFileSync(join(dir, '.sw031-owner'), 'owned by SW-031 b02-paired-intent.test.mjs\n', { flag: 'wx' });
  repo = join(dir, 'disposable-repo');
  mkdirSync(repo);
  const git = (...a) => execFileSync('git', a, { cwd: repo, windowsHide: true, stdio: 'ignore' });
  git('init'); git('config', '--local', 'user.name', 'sw031'); git('config', '--local', 'user.email', 'sw031@example.invalid');
  dbFile = join(dir, 'ledger.db');
  await startSecure();
});
after(async () => {
  try { await stopSecure(); } catch { /* already closed */ }
  if (dir && existsSync(join(dir, '.sw031-owner'))) rmSync(dir, { recursive: true, force: true });
});

describe('B02-A paired loopback -> approved project -> durable pending run (no CLI spawn)', () => {
  it('registers a canonical Git project, pairs over real HTTP, and grants one operation', async () => {
    const root = authority.registerApprovedProject('project.disposable', repo);
    assert.equal(root.toLowerCase(), repo.toLowerCase());
    const ch = authority.issuePairingChallenge(ORIGIN);
    assert.equal(ch.code.length, 16);
    const r = await pair(ORIGIN, ch.code, ch.challengeId);
    assert.equal(r.status, 200);
    assert.equal(r.json.pairedOrigin, ORIGIN);
    assert.ok(r.json.bearerToken.length >= 43);
    S.token = r.json.bearerToken; S.principalId = r.json.principalId;
    assert.equal(r.headers['access-control-allow-origin'], ORIGIN);
    authority.grantOperation(S.principalId, 'project.disposable', 'plugin.b02-neutral', 'op.b02-prepare', 'read', new Date(clock.now + 3600e3));
  });

  it('prepare returns 202 AWAITING_USER_APPROVAL with no process spawn; storage holds exact bytes, fingerprint and two events', async () => {
    const before = childHandles();
    const r = await call('POST', '/v1/runs/prepare', { headers: auth(), body: prepBody() });
    assert.equal(r.status, 202);
    assert.equal(r.json.lifecycleState, 'AWAITING_USER_APPROVAL');
    assert.equal(r.json.duplicate, false);
    assert.equal(r.json.requestId, 'req.1');
    assert.ok(!r.text.includes('Get-Date'));
    assert.equal(childHandles(), before, 'no child process handle opened');
    S.runId = r.json.runId;
    const raw = new DatabaseSync(dbFile, { readOnly: true });
    try {
    const row = raw.prepare('SELECT * FROM run_intents WHERE run_id=?').get(S.runId);
    assert.equal(row.prompt_text, PROMPT, 'exact prompt text including fences and line endings');
    assert.match(row.request_fingerprint, /^[0-9a-f]{64}$/);
    const ev = raw.prepare('SELECT sequence_no, state FROM run_events WHERE run_id=? ORDER BY sequence_no').all(S.runId);
    assert.deepEqual(ev.map((e) => [e.sequence_no, e.state]), [[1, 'CREATED'], [2, 'AWAITING_USER_APPROVAL']]);
    } finally { raw.close(); }
  });

  it('exact replay returns 200 duplicate with the same run and no new events; conflicts return 409', async () => {
    const r = await call('POST', '/v1/runs/prepare', { headers: auth(), body: prepBody() });
    assert.equal(r.status, 200);
    assert.equal(r.json.duplicate, true);
    assert.equal(r.json.runId, S.runId);
    assert.equal(ledger.countEvents(S.runId), 2);
    const changed = await call('POST', '/v1/runs/prepare', { headers: auth(), body: prepBody({ params: { prompt: PROMPT + 'x' } }) });
    assert.equal(changed.status, 409);
    const newReq = await call('POST', '/v1/runs/prepare', { headers: auth(), body: prepBody({ requestId: 'req.other' }) });
    assert.equal(newReq.status, 409);
    const newKey = await call('POST', '/v1/runs/prepare', { headers: auth(), body: prepBody({ idempotencyKey: 'idem.other' }) });
    assert.equal(newKey.status, 409);
    assert.equal(ledger.countEvents(S.runId), 2);
  });

  it('status lookup works and leaks no prompt, token, hash or database path', async () => {
    const r = await call('GET', '/v1/runs/' + S.runId, { headers: auth() });
    assert.equal(r.status, 200);
    assert.equal(r.json.lifecycleState, 'AWAITING_USER_APPROVAL');
    for (const secret of ['Get-Date', S.token, dbFile, 'fingerprint', 'sha256', 'prompt']) assert.ok(!r.text.includes(secret), 'leaked ' + secret);
  });

  it('survives a service restart: status, idempotency and bearer persist; nothing launches', async () => {
    await stopSecure();
    const before = childHandles();
    await startSecure();
    const st = await call('GET', '/v1/runs/' + S.runId, { headers: auth() });
    assert.equal(st.status, 200);
    assert.equal(st.json.lifecycleState, 'AWAITING_USER_APPROVAL');
    const replay = await call('POST', '/v1/runs/prepare', { headers: auth(), body: prepBody() });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.runId, S.runId);
    assert.equal(ledger.countEvents(S.runId), 2);
    assert.equal(childHandles(), before);
  });

  it('no secret (bearer token or pairing code) is present in the database files', async () => {
    const ch = authority.issuePairingChallenge(ORIGIN2);
    const r = await pair(ORIGIN2, ch.code, ch.challengeId);
    assert.equal(r.status, 200);
    S.token2 = r.json.bearerToken; S.principal2 = r.json.principalId;
    await stopSecure();
    const files = [dbFile, dbFile + '-wal'].filter(existsSync).map((f) => readFileSync(f).toString('latin1')).join('');
    for (const secret of [S.token, S.token2, ch.code]) assert.ok(!files.includes(secret));
    await startSecure();
  });

  it('negative: authentication and origin matrix', async () => {
    const b = prepBody({ requestId: 'req.neg', idempotencyKey: 'idem.neg' });
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth(ORIGIN, null), body: b })).status, 401, 'no token');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth(ORIGIN, 'bad-token'), body: b })).status, 401, 'bad token');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth(ORIGIN2), body: b })).status, 403, 'other paired origin');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth(null), body: b })).status, 403, 'missing origin');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth('null'), body: b })).status, 403, 'null origin');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth('https://evil.example'), body: b })).status, 403, 'web origin');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth(ORIGIN + '/path'), body: b })).status, 403, 'origin with path');
    assert.equal((await call('GET', '/v1/runs/' + S.runId, { headers: auth('http://localhost') })).status, 403);
    const real = Date.now();
    clock.now = real + 25 * 3600e3;
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: auth(), body: b })).status, 401, 'expired token');
    clock.now = real;
  });

  it('negative: pairing code lockout, expiry, reuse and wrong origin', async () => {
    const ch = authority.issuePairingChallenge(ORIGIN);
    for (let i = 0; i < 5; i++) assert.equal((await pair(ORIGIN, 'WRONGWRONGWRONG' + i, ch.challengeId)).status, 403);
    assert.equal((await pair(ORIGIN, ch.code, ch.challengeId)).status, 403, 'locked after 5 failures even with the right code');
    const ch2 = authority.issuePairingChallenge(ORIGIN);
    assert.equal((await pair(ORIGIN2, ch2.code, ch2.challengeId)).status, 403, 'wrong origin');
    assert.equal((await pair('https://evil.example', ch2.code, ch2.challengeId)).status, 403, 'web origin');
    assert.equal((await pair(ORIGIN, ch2.code, ch2.challengeId)).status, 200, 'wrong-origin attempts neither consumed nor counted');
    assert.equal((await pair(ORIGIN, ch2.code, ch2.challengeId)).status, 403, 'single use');
    const ch3 = authority.issuePairingChallenge(ORIGIN);
    const real = clock.now; clock.now = real + 121e3;
    assert.equal((await pair(ORIGIN, ch3.code, ch3.challengeId)).status, 403, 'expired');
    clock.now = real;
    assert.equal((await call('POST', '/v1/pairing/complete', { headers: { origin: ORIGIN }, body: { schemaVersion: 1, challengeId: 'x' } })).status, 400);
    assert.throws(() => authority.issuePairingChallenge('chrome-extension://' + 'q'.repeat(32)));
    assert.throws(() => authority.issuePairingChallenge(ORIGIN + '/'));
  });

  it('negative: grants, validation, size and malformed JSON', async () => {
    const h = auth();
    const bad = async (over, status, msg) => assert.equal((await call('POST', '/v1/runs/prepare', { headers: h, body: prepBody({ requestId: 'rq.' + msg, idempotencyKey: 'ik.' + msg, ...over }) })).status, status, msg);
    await bad({ projectId: 'project.unknown' }, 403, 'project');
    await bad({ pluginId: 'plugin.other' }, 403, 'plugin');
    await bad({ operationId: 'op.other' }, 403, 'operation');
    await bad({ params: {} }, 400, 'noprompt');
    await bad({ params: { prompt: ' \r\n\t ' } }, 400, 'whitespace');
    await bad({ params: { prompt: 'a'.repeat(16385) } }, 400, 'oversize');
    await bad({ params: { prompt: 'â‚¬'.repeat(5462) } }, 400, 'oversize-bytes');
    await bad({ params: { prompt: 'ok', argv: ['x'] } }, 400, 'extra-param');
    await bad({ shell: 'cmd /c calc' }, 400, 'extra-key');
    await bad({ requiresUserApproval: false }, 400, 'noapproval');
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: h, body: prepBody({ requestId: 'rq.big', idempotencyKey: 'ik.big', params: { prompt: 'a'.repeat(70000) } }) })).status, 413);
    assert.equal((await call('POST', '/v1/runs/prepare', { headers: h, raw: '{not json' })).status, 400);
    // grant expiry denies
    const real = clock.now; clock.now = real + 2 * 3600e3;
    const ch = authority.issuePairingChallenge(ORIGIN);
    clock.now = real;
    void ch;
    assert.equal(authority.authorize(S.principalId, 'project.disposable', 'plugin.b02-neutral', 'op.b02-prepare'), true);
    assert.equal(authority.authorize(S.principalId, 'project.disposable', 'plugin.b02-neutral', 'op.unknown'), false, 'operation without a trusted definition');
    clock.now = real + 2 * 3600e3;
    assert.equal(authority.authorize(S.principalId, 'project.disposable', 'plugin.b02-neutral', 'op.b02-prepare'), false, 'expired grant');
    clock.now = real;
  });

  it('negative: cross-principal run query is a uniform 404; unknown ids look identical', async () => {
    const a = await call('GET', '/v1/runs/' + S.runId, { headers: auth(ORIGIN2, S.token2) });
    const b = await call('GET', '/v1/runs/run.doesnotexist', { headers: auth(ORIGIN2, S.token2) });
    assert.equal(a.status, 404);
    assert.equal(b.status, 404);
    assert.equal(a.text, b.text);
  });

  it('negative: unsafe project roots are rejected by trusted registration', () => {
    const file = join(dir, 'afile.txt'); writeFileSync(file, 'x');
    const nogit = join(dir, 'nogit'); mkdirSync(nogit);
    const link = join(dir, 'junction');
    symlinkSync(repo, link, 'junction');
    const rejects = (p, label) => assert.throws(() => authority.registerApprovedProject('project.bad.' + label, p), /PROJECT_ROOT_REJECTED/, label);
    rejects('relative/path', 'relative');
    rejects(join(dir, 'missing'), 'missing');
    rejects(file, 'file');
    rejects(nogit, 'nogit');
    rejects(dir + '\\nogit\\..\\disposable-repo', 'traversal'); // literal ".." (path.join would collapse it)
    rejects(link, 'junction-root');
    rejects(join(link, 'sub'), 'junction-child');
  });

  it('secure mode registers no fixture endpoints; fixture app keeps its own routes; CORS is exact-origin only', async () => {
    assert.equal((await call('POST', '/v1/dispatch', { headers: auth(), body: {} })).status, 404);
    const pre = await call('OPTIONS', '/v1/runs/prepare', { headers: { origin: ORIGIN } });
    assert.equal(pre.status, 204);
    assert.equal(pre.headers['access-control-allow-origin'], ORIGIN);
    const evil = await call('OPTIONS', '/v1/runs/prepare', { headers: { origin: 'https://evil.example' } });
    assert.equal(evil.status, 403);
    assert.equal(evil.headers['access-control-allow-origin'], undefined);
    assert.notEqual(pre.headers['access-control-allow-origin'], '*');
    const fx = createM03App({ driver: {}, authorize: () => ({}), coordinator: {}, expectedToken: 'x' });
    const routes = fx.printRoutes({ commonPrefix: false });
    assert.ok(routes.includes('/v1/dispatch'));
    assert.ok(!routes.includes('/v1/pairing') && !routes.includes('/v1/runs'));
    await fx.close();
  });

  it('no module reachable from the secure path imports process-spawning APIs', () => {
    for (const f of ['storage/sqliteLedger.js', 'projects/pairedAuthority.js', 'runs/durableIntentCoordinator.js', 'transports/http/secureRoutes.js']) {
      const src = readFileSync(resolve('apps/daemon/dist', f), 'utf8');
      assert.ok(!/child_process|node:worker_threads|\bspawn\b|\bexecFile\b/.test(src), f);
    }
  });
});
