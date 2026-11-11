import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, symlinkSync, lstatSync, rmdirSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { startSecureDaemon, SecureStartupError } from '../../apps/daemon/dist/bootstrap/secureMain.js';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';
import { assertOrInitializePrivateDataRoot } from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = realpathSync.native(resolve(HERE, '..', '..'));
const MAIN_JS = join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', 'main.js');
// SW-040: the secure entry accepts only verified-private strict children of .switchyard-data. Repos and other
// non-data fixtures live in task scratch; every DATA root lives under the private test tree.
const BASE = join(ROOT, '.switchyard-dev', 'cache', 'sw040');
const PRIVATE_BASE = join(ROOT, '.switchyard-data', 'sw040');
const ORIGIN = 'chrome-extension://' + 'e'.repeat(32);
const ORIGIN_OTHER = 'chrome-extension://' + 'f'.repeat(32);
const PLUGIN = 'plugin.b02-neutral';
const OP = 'op.b02-read';
const catalog = () => createOperationCatalog([{ pluginId: PLUGIN, operationId: OP, effectClass: 'read', verified: true }]);

let dir, pdir, repo;
const started = [];
const children = new Set();

function call(base, method, path, { headers = {}, body } = {}) {
  return new Promise((res, rej) => {
    const u = new URL(base);
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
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
const prep = (n, over = {}) => ({
  schemaVersion: 1, requestId: 'req.' + n, projectId: 'project.disposable', pluginId: PLUGIN, operationId: OP,
  idempotencyKey: 'idem.' + n, params: { prompt: 'p' + n }, requestedAt: new Date().toISOString(), requiresUserApproval: true, ...over,
});
const handles = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

async function boot(name, extra = {}) {
  const dataRoot = join(pdir, name);
  const d = await startSecureDaemon({ projectRoot: ROOT, dataRoot, operationCatalog: catalog(), ...extra });
  started.push(d);
  return { d, dataRoot, db: join(dataRoot, 'secure-ledger.db') };
}
async function pair(d, origin = ORIGIN) {
  const ch = d.authority.issuePairingChallenge(origin);
  const r = await call(d.url, 'POST', '/v1/pairing/complete', { headers: { origin }, body: { schemaVersion: 1, challengeId: ch.challengeId, code: ch.code } });
  assert.equal(r.status, 200);
  return { principalId: r.json.principalId, h: { origin, authorization: 'Bearer ' + r.json.bearerToken } };
}
const rows = (db, sql, ...a) => {
  const c = new DatabaseSync(db, { readOnly: true });
  try { return c.prepare(sql).all(...a); } finally { c.close(); }
};
const rejects = async (opts, code) => {
  await assert.rejects(async () => { const d = await startSecureDaemon(opts); await d.close(); }, (e) => e instanceof SecureStartupError && e.code === code && e.message === code, code);
};

function runMain(env, { wantListen = false } = {}) {
  const clean = { ...process.env };
  for (const k of Object.keys(clean)) if (k.startsWith('MY_CENTCOM_') || k === 'PORT' || k === 'M03_FIXTURE_TOKEN') delete clean[k];
  const child = spawn(process.execPath, [MAIN_JS], { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], cwd: ROOT, env: { ...clean, ...env } });
  children.add(child);
  const st = { child, out: '', err: '', exit: undefined, bytes: 0 };
  const cap = (d, k) => { st.bytes += d.length; if (st.bytes > 256 * 1024) child.kill('SIGKILL'); else st[k] += d.toString('utf8'); };
  child.stdout.on('data', (d) => cap(d, 'out'));
  child.stderr.on('data', (d) => cap(d, 'err'));
  st.done = new Promise((res) => child.once('exit', (code, signal) => { st.exit = { code, signal }; children.delete(child); res(st.exit); }));
  const timer = setTimeout(() => child.kill('SIGKILL'), 15_000);
  st.done.then(() => clearTimeout(timer));
  st.port = async () => {
    const until = Date.now() + 15_000;
    while (Date.now() < until) {
      const m = /listening at http:\/\/127\.0\.0\.1:(\d+)/.exec(st.out);
      if (m) return Number(m[1]);
      if (st.exit) throw new Error('exited early ' + JSON.stringify(st.exit) + st.err);
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error('no port');
  };
  st.stop = async () => { if (!st.exit) { child.kill(); await st.done; } };
  return st;
}

before(() => {
  mkdirSync(BASE, { recursive: true });
  mkdirSync(PRIVATE_BASE, { recursive: true });
  const id = randomBytes(6).toString('hex');
  dir = join(BASE, 'startup-' + id);
  pdir = join(PRIVATE_BASE, 'startup-' + id);
  mkdirSync(dir);
  mkdirSync(pdir);
  writeFileSync(join(dir, '.sw040-owner'), 'owned by b02-secure-startup.test.mjs\n', { flag: 'wx' });
  writeFileSync(join(pdir, '.sw040-owner'), 'owned by b02-secure-startup.test.mjs\n', { flag: 'wx' });
  repo = join(dir, 'repo');
  mkdirSync(repo);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
});
after(async () => {
  for (const c of children) c.kill('SIGKILL');
  for (const d of started) { try { await d.close(); } catch { /* already closed */ } }
  const link = join(dir ?? '', 'junction');
  try { if (lstatSync(link).isSymbolicLink()) rmdirSync(link); } catch { /* absent */ }
  for (const d of [dir, pdir]) if (d && existsSync(join(d, '.sw040-owner'))) rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-034 startSecureDaemon: loopback-only, fail-closed, no process, no fixture surface', () => {
  it('starts with an EMPTY default catalog, binds 127.0.0.1 only, and /health is noninformative', async () => {
    const d = await startSecureDaemon({ projectRoot: ROOT, dataRoot: join(pdir, 'empty') });
    started.push(d);
    assert.equal(d.app.server.address().address, '127.0.0.1');
    assert.match(d.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    const h = await call(d.url, 'GET', '/health');
    assert.equal(h.status, 200);
    assert.deepEqual(h.json, { status: 'ok' });
    for (const secret of ['fixture-token', 'secure-ledger', dir, ROOT, 'plugin', 'grant', 'Bearer']) assert.ok(!h.text.includes(secret), secret);
    assert.equal((await call(d.url, 'POST', '/v1/dispatch', { headers: { authorization: 'Bearer fixture-token-m03' }, body: {} })).status, 404);
    await d.close();
    await d.close(); // idempotent
  });

  it('a non-loopback interface cannot reach the listener', async () => {
    const d = await startSecureDaemon({ projectRoot: ROOT, dataRoot: join(pdir, 'loopback') });
    started.push(d);
    const external = Object.values(os.networkInterfaces()).flat().find((i) => i && i.family === 'IPv4' && !i.internal);
    if (!external) { await d.close(); return; } // no external IPv4 interface: recorded as NOT_VERIFIED in the report
    const outcome = await new Promise((res) => {
      const s = net.connect({ host: external.address, port: d.port, timeout: 2000 });
      s.once('connect', () => { s.destroy(); res('connected'); });
      s.once('timeout', () => { s.destroy(); res('timeout'); });
      s.once('error', (e) => res(e.code ?? 'error'));
    });
    assert.notEqual(outcome, 'connected');
    await d.close();
  });

  it('rejects invalid ports, unsafe or unverified project roots, unexpected data roots and an unowned data directory, without deleting anything', async () => {
    for (const port of [-1, 65536, 1.5, '80', NaN, null]) await rejects({ projectRoot: ROOT, dataRoot: join(pdir, 'p'), port }, 'PORT_INVALID');
    await rejects({ projectRoot: 'relative/path' }, 'PROJECT_ROOT_INVALID');
    await rejects({ projectRoot: '' }, 'PROJECT_ROOT_INVALID');
    await rejects({ projectRoot: join(ROOT, 'does-not-exist') }, 'PROJECT_ROOT_INVALID');
    await rejects({ projectRoot: repo }, 'PROJECT_ROOT_INVALID'); // a Git root, but not my-centcom
    await rejects({ projectRoot: ROOT + '\\apps\\..' }, 'PROJECT_ROOT_INVALID');
    const link = join(dir, 'junction');
    symlinkSync(ROOT, link, 'junction');
    await rejects({ projectRoot: link }, 'PROJECT_ROOT_INVALID');
    await rejects({ projectRoot: ROOT, dataRoot: join(link, 'x') }, 'DATA_ROOT_INVALID');
    await rejects({ projectRoot: ROOT, dataRoot: dir + '\\a\\..\\b' }, 'DATA_ROOT_INVALID');
    await rejects({ projectRoot: ROOT, dataRoot: join(ROOT, '.switchyard-dev', 'cache', 'other-place') }, 'DATA_ROOT_INVALID');
    // The historical SW-034 scratch location is no longer a secure data root (SW-040); nothing is created there.
    const legacy = join(ROOT, '.switchyard-dev', 'cache', 'sw034-b02c');
    const legacyList = () => (existsSync(legacy) ? readdirSync(legacy).join('|') : 'ABSENT');
    const legacyBefore = legacyList();
    await rejects({ projectRoot: ROOT, dataRoot: join(legacy, 'x') }, 'DATA_ROOT_INVALID');
    assert.equal(legacyList(), legacyBefore);
    await rejects({ projectRoot: ROOT, dataRoot: join(dirname(ROOT), 'sw034-outside') }, 'DATA_ROOT_INVALID');
    await rejects({ projectRoot: ROOT, dataRoot: 'relative' }, 'DATA_ROOT_INVALID');
    await rejects({ projectRoot: ROOT, dataRoot: ROOT }, 'DATA_ROOT_INVALID');
    // A junction in the project path that points elsewhere is not followed.
    await rejects({ projectRoot: ROOT, dataRoot: join(link, '.switchyard-data', 'sw040', 'x') }, 'DATA_ROOT_INVALID');
    try { rmdirSync(link); } catch { /* removed in after() */ }
    // Unowned, non-empty directory with an ordinary inherited ACL: refused (not private) and left untouched.
    const unowned = join(pdir, 'unowned');
    mkdirSync(unowned);
    writeFileSync(join(unowned, 'precious.txt'), 'keep me');
    await rejects({ projectRoot: ROOT, dataRoot: unowned }, 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    assert.deepEqual(readdirSync(unowned), ['precious.txt']);
    assert.equal(readFileSync(join(unowned, 'precious.txt'), 'utf8'), 'keep me');
    await rejects({ projectRoot: ROOT, dataRoot: join(pdir, 'c'), operationCatalog: {} }, 'CATALOG_INVALID');
  });

  it('never overwrites existing data: a future-schema or non-database file fails closed and is left as found', async () => {
    const future = join(pdir, 'future');
    assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: future }); // the real helper; the database inherits its private ACL
    const dbp = join(future, 'secure-ledger.db');
    const raw = new DatabaseSync(dbp);
    raw.exec('CREATE TABLE marker (v TEXT); INSERT INTO marker VALUES (\'keep\'); PRAGMA user_version=99');
    raw.close();
    await rejects({ projectRoot: ROOT, dataRoot: future }, 'LEDGER_OPEN_FAILED');
    const check = new DatabaseSync(dbp, { readOnly: true });
    try {
      assert.equal(check.prepare('PRAGMA user_version').get().user_version, 99);
      assert.equal(check.prepare('SELECT v FROM marker').get().v, 'keep');
    } finally { check.close(); }

    const junk = join(pdir, 'junk');
    assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: junk });
    const bytes = Buffer.from('this is not a sqlite database, do not overwrite');
    writeFileSync(join(junk, 'secure-ledger.db'), bytes);
    await rejects({ projectRoot: ROOT, dataRoot: junk }, 'LEDGER_OPEN_FAILED');
    assert.deepEqual(readFileSync(join(junk, 'secure-ledger.db')), bytes);
  });

  it('a port already in use fails closed with a sanitized code and closes the ledger', async () => {
    const first = await startSecureDaemon({ projectRoot: ROOT, dataRoot: join(pdir, 'busy') });
    started.push(first);
    await rejects({ projectRoot: ROOT, dataRoot: join(pdir, 'busy2'), port: first.port }, 'LISTEN_FAILED');
    await first.close();
    // The failed attempt released its database handle: the directory can be reused immediately.
    const again = await startSecureDaemon({ projectRoot: ROOT, dataRoot: join(pdir, 'busy2') });
    started.push(again);
    await again.close();
  });
});

describe('SW-034 secure restart, revocation, preflight privacy and no-launch proof (TEST SETUP uses trusted in-process hooks, not a user gesture)', () => {
  it('pending and queued runs survive restart unchanged; uncertain runs become UNKNOWN exactly once; token survives', async () => {
    let { d, dataRoot, db } = await boot('restart');
    d.authority.registerApprovedProject('project.disposable', repo);
    const { principalId, h } = await pair(d);
    const hour = new Date(Date.now() + 3600e3);
    d.authority.grantOperation(principalId, 'project.disposable', PLUGIN, OP, 'read', hour);
    const before = handles();
    const pendingId = (await call(d.url, 'POST', '/v1/runs/prepare', { headers: h, body: prep('pending') })).json.runId;
    const queuedId = (await call(d.url, 'POST', '/v1/runs/prepare', { headers: h, body: prep('queued') })).json.runId;
    const proof = d.authority.issueLocalApprovalChallenge({ principalId, runId: queuedId });
    const ap = await call(d.url, 'POST', `/v1/runs/${queuedId}/approve`, { headers: h, body: { schemaVersion: 1, approvalId: proof.approvalId, approvalCode: proof.approvalCode } });
    assert.equal(ap.status, 200);
    assert.equal(ap.json.lifecycleState, 'QUEUED');
    assert.equal(handles(), before, 'HTTP actions opened no child process handle');
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(rows(db, 'SELECT lifecycle_state AS s FROM run_intents WHERE run_id=?', queuedId)[0].s, 'QUEUED', 'QUEUED is a receipt; nothing dequeues it');
    await d.close();

    const seed = new DatabaseSync(db);
    try {
      seed.exec('PRAGMA foreign_keys=ON');
      for (const s of ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED']) {
        const id = 'run.seed-' + s;
        seed.prepare('INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').run(id, principalId, 'rq.' + id, 'ik.' + id, 'a'.repeat(64), 'project.disposable', PLUGIN, OP, 't', s, '2026-11-05T12:00:00.000Z', '2026-11-05T12:00:00.000Z');
        seed.prepare('INSERT INTO run_events VALUES (?,?,?,?,?)').run(id, 1, s, '2026-11-05T12:00:00.000Z', 'seed');
      }
    } finally { seed.close(); }

    const eventCount = (id) => rows(db, 'SELECT count(*) AS n FROM run_events WHERE run_id=?', id)[0].n;
    const pendingEvents = eventCount(pendingId), queuedEvents = eventCount(queuedId);
    ({ d } = { d: await startSecureDaemon({ projectRoot: ROOT, dataRoot, operationCatalog: catalog() }) });
    started.push(d);
    assert.equal(d.recovered, 4);
    assert.equal(eventCount(pendingId), pendingEvents);
    assert.equal(eventCount(queuedId), queuedEvents);
    const st = async (id) => (await call(d.url, 'GET', '/v1/runs/' + id, { headers: h })).json.lifecycleState;
    assert.equal(await st(pendingId), 'AWAITING_USER_APPROVAL');
    assert.equal(await st(queuedId), 'QUEUED');
    for (const s of ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED']) {
      const id = 'run.seed-' + s;
      assert.deepEqual(rows(db, 'SELECT state FROM run_events WHERE run_id=? ORDER BY sequence_no', id).map((r) => r.state), [s, 'UNKNOWN']);
      assert.equal(await st(id), 'UNKNOWN');
    }
    await d.close();
    const d2 = await startSecureDaemon({ projectRoot: ROOT, dataRoot, operationCatalog: catalog() });
    started.push(d2);
    assert.equal(d2.recovered, 0, 'a repeat restart adds nothing');
    assert.equal(rows(db, "SELECT count(*) AS n FROM run_events WHERE state='UNKNOWN'")[0].n, 4);
    await d2.close();
  });

  it('grant revocation blocks prepare and approve but the owner can still cancel; principal revocation blocks everything', async () => {
    const { d, db } = await boot('revoke');
    d.authority.registerApprovedProject('project.disposable', repo);
    const { principalId, h } = await pair(d);
    const grantId = d.authority.grantOperation(principalId, 'project.disposable', PLUGIN, OP, 'read', new Date(Date.now() + 3600e3));
    const runA = (await call(d.url, 'POST', '/v1/runs/prepare', { headers: h, body: prep('ra') })).json.runId;
    const runB = (await call(d.url, 'POST', '/v1/runs/prepare', { headers: h, body: prep('rb') })).json.runId;
    const proof = d.authority.issueLocalApprovalChallenge({ principalId, runId: runB });
    assert.equal(d.authority.revokeGrant(grantId), true);
    assert.equal(d.authority.revokeGrant(grantId), false);
    assert.equal((await call(d.url, 'POST', '/v1/runs/prepare', { headers: h, body: prep('rc') })).status, 403);
    const apBody = { schemaVersion: 1, approvalId: proof.approvalId, approvalCode: proof.approvalCode };
    assert.equal((await call(d.url, 'POST', `/v1/runs/${runB}/approve`, { headers: h, body: apBody })).status, 403);
    assert.throws(() => d.authority.issueLocalApprovalChallenge({ principalId, runId: runA }), /APPROVAL_NOT_AUTHORIZED/);
    const cancel = await call(d.url, 'POST', `/v1/runs/${runA}/cancel`, { headers: h, body: { schemaVersion: 1, reason: 'user' } });
    assert.equal(cancel.status, 200);
    assert.equal(cancel.json.lifecycleState, 'CANCELLED');
    assert.equal(rows(db, 'SELECT count(*) AS n FROM run_events WHERE run_id=? AND state=?', runB, 'QUEUED')[0].n, 0, 'denied approve added no queued event');
    // Other principal / wrong origin / missing bearer cannot cancel.
    const other = await pair(d, ORIGIN_OTHER);
    assert.equal((await call(d.url, 'POST', `/v1/runs/${runB}/cancel`, { headers: other.h, body: { schemaVersion: 1, reason: 'x' } })).status, 404);
    assert.equal((await call(d.url, 'POST', `/v1/runs/${runB}/cancel`, { headers: { ...h, origin: ORIGIN_OTHER }, body: { schemaVersion: 1, reason: 'x' } })).status, 403);
    assert.equal((await call(d.url, 'POST', `/v1/runs/${runB}/cancel`, { headers: { origin: ORIGIN }, body: { schemaVersion: 1, reason: 'x' } })).status, 401);
    assert.equal(d.authority.revokePrincipal(principalId), true);
    assert.equal((await call(d.url, 'GET', `/v1/runs/${runB}`, { headers: h })).status, 401);
    assert.equal((await call(d.url, 'POST', `/v1/runs/${runB}/cancel`, { headers: h, body: { schemaVersion: 1, reason: 'x' } })).status, 401);
    await d.close();
  });

  it('OPTIONS preflight reveals no pairing state: paired and unpaired well-formed origins get identical answers; malformed origins are refused; no wildcard', async () => {
    const { d } = await boot('preflight');
    d.authority.registerApprovedProject('project.disposable', repo);
    await pair(d, ORIGIN); // ORIGIN is paired; ORIGIN_OTHER is not
    const probe = (origin) => call(d.url, 'OPTIONS', '/v1/runs/prepare', { headers: origin === undefined ? {} : { origin } });
    const paired = await probe(ORIGIN), unpaired = await probe(ORIGIN_OTHER);
    assert.equal(paired.status, 204);
    assert.equal(unpaired.status, 204);
    assert.equal(paired.text, '');
    assert.equal(unpaired.text, '');
    const norm = (r, o) => JSON.stringify(Object.entries(r.headers).filter(([k]) => !['date', 'connection', 'keep-alive', 'x-centcom-correlation-id'].includes(k)).map(([k, v]) => [k, v === o ? '<ORIGIN>' : v]).sort());
    assert.equal(norm(paired, ORIGIN), norm(unpaired, ORIGIN_OTHER), 'headers differ only by the echoed requester origin (SW-062: and the per-request correlation id, which carries no pairing state)');
    assert.match(paired.headers['x-centcom-correlation-id'], /^corr\.[A-Za-z0-9_-]{8,40}$/);
    assert.equal(unpaired.headers['access-control-allow-origin'], ORIGIN_OTHER);
    assert.notEqual(paired.headers['access-control-allow-origin'], '*');
    for (const bad of [undefined, 'https://evil.example', 'null', 'chrome-extension://short']) {
      const r = await probe(bad);
      assert.equal(r.status, 403);
      assert.equal(r.headers['access-control-allow-origin'], undefined);
    }
    // The preflight grants nothing: real requests still require exact Origin and bearer.
    assert.equal((await call(d.url, 'POST', '/v1/runs/prepare', { headers: { origin: ORIGIN_OTHER }, body: prep('x') })).status, 401);
    await d.close();
  });

  it('secure-path source modules contain no process-launch capability', () => {
    const src = (p) => readFileSync(join(ROOT, 'apps', 'daemon', 'src', ...p.split('/')), 'utf8');
    for (const f of ['bootstrap/secureMain.ts', 'plugins/registry/operationCatalog.ts', 'projects/pairedAuthority.ts', 'runs/durableIntentCoordinator.ts', 'storage/sqliteLedger.ts', 'transports/http/secureRoutes.ts']) {
      const text = src(f);
      assert.doesNotMatch(text, /child_process|\bspawn\(|execFile|(?<![.\w])exec\(|\bfork\(|worker_threads|FakePluginDriver|fixtureAuthorization|inMemoryCoordinator|fixture-token/, f);
    }
    const dist = readFileSync(join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', 'secureMain.js'), 'utf8');
    assert.doesNotMatch(dist, /child_process/);
  });
});

describe('SW-034 direct entry (real child processes, bounded to 15 s / 256 KiB, shell:false, windowsHide)', () => {
  it('default startup with no configuration fails closed: nonzero exit, sanitized code, no listener, no fixture daemon', async () => {
    const st = runMain({});
    const exit = await st.done;
    assert.notEqual(exit.code, 0);
    assert.match(st.err, /Startup failure: PROJECT_ROOT_INVALID/);
    assert.doesNotMatch(st.out, /listening/);
    assert.doesNotMatch(st.err + st.out, /fixture-token|[A-Za-z]:\\/);
  });

  it('MODE=fixture without the second opt-in variable is refused; unknown modes are refused', async () => {
    const a = runMain({ MY_CENTCOM_MODE: 'fixture' });
    assert.notEqual((await a.done).code, 0);
    assert.match(a.err, /FIXTURE_MODE_NOT_ENABLED/);
    assert.doesNotMatch(a.out, /listening/);
    const b = runMain({ MY_CENTCOM_ALLOW_FIXTURE: '1', MY_CENTCOM_PROJECT_ROOT: '' });
    assert.notEqual((await b.done).code, 0, 'ALLOW alone does not enable fixture mode');
    assert.doesNotMatch(b.out, /M03 daemon/);
    const c = runMain({ MY_CENTCOM_MODE: 'bogus' });
    assert.notEqual((await c.done).code, 0);
    assert.match(c.err, /MODE_INVALID/);
  });

  it('explicit verified root + private .switchyard-data child starts the secure daemon; fixture token and /v1/dispatch are absent; invalid PORT fails', async () => {
    const dataRoot = join(pdir, 'direct-data');
    const st = runMain({ MY_CENTCOM_PROJECT_ROOT: ROOT, MY_CENTCOM_DATA_ROOT: dataRoot, PORT: '0' });
    try {
      const port = await st.port();
      assert.match(st.out, /secure nonexecuting daemon/);
      const base = 'http://127.0.0.1:' + port;
      assert.deepEqual((await call(base, 'GET', '/health')).json, { status: 'ok' });
      assert.equal((await call(base, 'POST', '/v1/dispatch', { headers: { authorization: 'Bearer fixture-token-m03' }, body: {} })).status, 404);
      assert.equal((await call(base, 'POST', '/v1/runs/prepare', { headers: { origin: ORIGIN, authorization: 'Bearer fixture-token-m03' }, body: prep('f') })).status, 401);
    } finally { await st.stop(); }
    assert.ok(existsSync(join(dataRoot, 'secure-ledger.db')));
    const bad = runMain({ MY_CENTCOM_PROJECT_ROOT: ROOT, MY_CENTCOM_DATA_ROOT: dataRoot, PORT: '70000' });
    assert.notEqual((await bad.done).code, 0);
    assert.match(bad.err, /PORT_INVALID/);
    const bad2 = runMain({ MY_CENTCOM_PROJECT_ROOT: ROOT, MY_CENTCOM_DATA_ROOT: join(dirname(ROOT), 'outside-sw034'), PORT: '0' });
    assert.notEqual((await bad2.done).code, 0);
    assert.match(bad2.err, /DATA_ROOT_INVALID/);
  });

  it('explicit two-variable fixture opt-in still starts the legacy fixture daemon (dispatch route present)', async () => {
    const st = runMain({ MY_CENTCOM_MODE: 'fixture', MY_CENTCOM_ALLOW_FIXTURE: '1', PORT: '0' });
    try {
      const port = await st.port();
      assert.match(st.out, /M03 daemon/);
      const r = await call('http://127.0.0.1:' + port, 'POST', '/v1/dispatch', { headers: { authorization: 'Bearer wrong' }, body: {} });
      assert.notEqual(r.status, 404, 'fixture dispatch exists only under explicit opt-in');
    } finally { await st.stop(); }
  });

  it('no owned child survives the suite', () => {
    assert.equal(children.size, 0);
  });
});
