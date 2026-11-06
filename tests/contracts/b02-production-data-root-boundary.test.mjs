import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, symlinkSync, rmdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { startSecureDaemon, SecureStartupError } from '../../apps/daemon/dist/bootstrap/secureMain.js';
import { verifyPrivateDataFiles } from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';

/**
 * SW-040: the secure entry has exactly ONE data-root policy. Every startSecureDaemon call, whoever makes it
 * (compiled main.js, a test, another local caller), must use a strict canonical child of <root>\.switchyard-data
 * that passes the private-ACL check BEFORE SQLite is opened or any port is bound. The historical SW-034 scratch
 * location is not a secure data root any more.
 *
 * Fail-closed cases run against a DISPOSABLE project root (package.json + manifest.txt + .git created under the
 * SW-040 scratch tree) so that, if the policy regressed, the old behavior would create files in that disposable tree
 * and never in the real .switchyard-dev/cache/sw034-b02c or .switchyard-data. A DACL match is NOT same-user or
 * sandbox-token isolation.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw040');
const PRIVATE_TESTS = join(ROOT, '.switchyard-data', 'sw040');
const REAL_LEGACY = join(ROOT, '.switchyard-dev', 'cache', 'sw034-b02c');
const MAIN_JS = join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', 'main.js');
const ORIGIN = 'chrome-extension://' + 'd'.repeat(32);
const PLUGIN = 'plugin.b02-neutral';
const OP = 'op.b02-read';

let run, privRun, repo;
const children = new Set();
const started = [];
const listing = (p) => (existsSync(p) ? readdirSync(p).sort().join('|') : 'ABSENT');
const servers = () => process.getActiveResourcesInfo().filter((n) => n === 'TCPServerWrap').length;
const icacls = (p) => execFileSync('icacls', [p], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 20000 }).replace(/Successfully processed[\s\S]*$/, '').trim();

function call(base, method, path, { headers = {}, body } = {}) {
  return new Promise((res, rej) => {
    const u = new URL(base);
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const h = { ...headers };
    if (payload !== undefined) { h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(payload); }
    const r = http.request({ host: u.hostname, port: u.port, path, method, headers: h }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => { const t = Buffer.concat(chunks).toString('utf8'); let json; try { json = JSON.parse(t); } catch { /* not json */ } res({ status: resp.statusCode, json, text: t }); });
    });
    r.on('error', rej);
    if (payload !== undefined) r.write(payload);
    r.end();
  });
}

/** A disposable "my-centcom" root: enough for verifyProjectRoot, inside the task scratch tree. */
function fakeRoot(name) {
  const r = join(run, name);
  mkdirSync(r);
  writeFileSync(join(r, 'package.json'), '{"name":"my-centcom"}');
  writeFileSync(join(r, 'manifest.txt'), 'x');
  mkdirSync(join(r, '.git'));
  return r;
}

const expectCode = async (opts, code) => {
  const before = servers();
  await assert.rejects(async () => { const d = await startSecureDaemon(opts); await d.close(); }, (e) => e instanceof SecureStartupError && e.code === code && e.message === code, code);
  assert.equal(servers(), before, 'no listener was left behind');
};
const noTraces = (r) => {
  assert.equal(existsSync(join(r, '.switchyard-dev')), false, 'nothing was created under the legacy scratch location');
  assert.equal(existsSync(join(r, '.switchyard-data', 'secure-ledger.db')), false);
};

function runMain(env) {
  const clean = { ...process.env };
  for (const k of Object.keys(clean)) if (k.startsWith('MY_CENTCOM_') || k === 'PORT' || k === 'M03_FIXTURE_TOKEN') delete clean[k];
  const child = spawn(process.execPath, [MAIN_JS], { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], cwd: ROOT, env: { ...clean, ...env } });
  children.add(child);
  const st = { out: '', err: '', exit: undefined, bytes: 0 };
  const cap = (d, k) => { st.bytes += d.length; if (st.bytes > 256 * 1024) child.kill('SIGKILL'); else st[k] += d.toString('utf8'); };
  child.stdout.on('data', (d) => cap(d, 'out'));
  child.stderr.on('data', (d) => cap(d, 'err'));
  st.done = new Promise((res) => child.once('exit', (code, signal) => { st.exit = { code, signal }; children.delete(child); res(st.exit); }));
  const timer = setTimeout(() => child.kill('SIGKILL'), 15_000);
  st.done.then(() => clearTimeout(timer));
  st.stop = async () => { if (!st.exit) { child.kill(); await st.done; } };
  return st;
}

before(() => {
  assert.ok(existsSync(join(SCRATCH, '.sw040-owner')) && existsSync(join(PRIVATE_TESTS, '.sw040-owner')), 'task-owned SW-040 roots must exist');
  const id = randomBytes(5).toString('hex');
  run = join(SCRATCH, 'dr-' + id);
  privRun = join(PRIVATE_TESTS, 'dr-' + id);
  mkdirSync(run);
  mkdirSync(privRun);
  writeFileSync(join(run, '.sw040-owner'), 'owned by b02-production-data-root-boundary.test.mjs\n', { flag: 'wx' });
  writeFileSync(join(privRun, '.sw040-owner'), 'owned by b02-production-data-root-boundary.test.mjs\n', { flag: 'wx' });
  repo = join(run, 'repo');
  mkdirSync(repo);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
});
after(async () => {
  for (const c of children) c.kill('SIGKILL');
  for (const d of started) { try { await d.close(); } catch { /* closed */ } }
  for (const dirp of [run, privRun]) {
    if (!dirp) continue;
    if (existsSync(join(dirp, '.sw040-owner'))) rmSync(dirp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});

describe('SW-040 startSecureDaemon: the legacy SW-034 scratch location is not a secure data root', () => {
  it('rejects the exact legacy prefix and a strict child of it, creating nothing, in a disposable project root', async () => {
    const r = fakeRoot('legacy');
    const prefix = join(r, '.switchyard-dev', 'cache', 'sw034-b02c');
    await expectCode({ projectRoot: r, dataRoot: prefix }, 'DATA_ROOT_INVALID');
    await expectCode({ projectRoot: r, dataRoot: join(prefix, 'child') }, 'DATA_ROOT_INVALID');
    await expectCode({ projectRoot: r, dataRoot: join(prefix, 'a', 'b') }, 'DATA_ROOT_INVALID');
    noTraces(r);
  });

  it('rejects every other .switchyard-dev path, outside paths, lookalikes, traversal, relative and non-string values', async () => {
    const r = fakeRoot('others');
    for (const p of [
      join(r, '.switchyard-dev', 'cache', 'sw040', 'x'),
      join(r, '.switchyard-dev', 'cache', 'anything'),
      join(r, 'somewhere'),
      join(dirname(r), 'outside-sw040'),
      join(r, '.switchyard-data-evil', 'x'),
      join(r, '.switchyard-datax'),
      r,
      r + '\\.switchyard-data\\a\\..\\b',
      r + '\\.switchyard-dev\\..\\.switchyard-data\\..\\x',
      'relative\\path',
      '',
    ]) await expectCode({ projectRoot: r, dataRoot: p }, 'DATA_ROOT_INVALID');
    for (const bad of [5, {}, [], true, null]) await expectCode({ projectRoot: r, dataRoot: bad }, 'DATA_ROOT_INVALID');
    noTraces(r);
    assert.equal(existsSync(join(r, '.switchyard-data')), false, 'a rejected path creates not even the runtime-data parent');
  });

  it('refuses the .switchyard-data parent itself with the confidentiality code and does not create or alter it', async () => {
    const r = fakeRoot('parent');
    await expectCode({ projectRoot: r, dataRoot: join(r, '.switchyard-data') }, 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    assert.equal(existsSync(join(r, '.switchyard-data')), false);
    const sharedDb = join(ROOT, '.switchyard-data', 'secure-ledger.db');
    const before = existsSync(sharedDb) ? statSync(sharedDb) : undefined;
    await expectCode({ projectRoot: ROOT, dataRoot: join(ROOT, '.switchyard-data') }, 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    if (before) { const after = statSync(sharedDb); assert.equal(after.size, before.size); assert.equal(after.mtimeMs, before.mtimeMs); }
  });

  it('rejects junction aliases (the child itself, an intermediate, and .switchyard-data) without writing through them', async () => {
    const r = fakeRoot('alias');
    const elsewhere = join(run, 'alias-target');
    mkdirSync(elsewhere);
    mkdirSync(join(r, '.switchyard-data'));
    symlinkSync(elsewhere, join(r, '.switchyard-data', 'jx'), 'junction');
    await expectCode({ projectRoot: r, dataRoot: join(r, '.switchyard-data', 'jx') }, 'DATA_ROOT_INVALID');
    await expectCode({ projectRoot: r, dataRoot: join(r, '.switchyard-data', 'jx', 'child') }, 'DATA_ROOT_INVALID');
    assert.deepEqual(readdirSync(elsewhere), [], 'nothing was created through the junction');
    rmdirSync(join(r, '.switchyard-data', 'jx'));
    rmdirSync(join(r, '.switchyard-data'));
    symlinkSync(elsewhere, join(r, '.switchyard-data'), 'junction');
    await expectCode({ projectRoot: r, dataRoot: join(r, '.switchyard-data', 'child') }, 'DATA_ROOT_INVALID');
    assert.deepEqual(readdirSync(elsewhere), []);
    rmdirSync(join(r, '.switchyard-data'));
    // an alias project root is not followed either
    symlinkSync(ROOT, join(run, 'rootlink'), 'junction');
    await expectCode({ projectRoot: join(run, 'rootlink'), dataRoot: join(run, 'rootlink', '.switchyard-data', 'sw040', 'x') }, 'PROJECT_ROOT_INVALID');
    rmdirSync(join(run, 'rootlink'));
  });

  it('rejects a pre-existing insecure descendant without opening a database, rewriting its ACL or touching its files', async () => {
    const r = fakeRoot('insecure');
    const target = join(r, '.switchyard-data', 'insecure');
    mkdirSync(join(r, '.switchyard-data'));
    mkdirSync(target);
    writeFileSync(join(target, 'precious.txt'), 'keep me');
    const aclBefore = icacls(target);
    await expectCode({ projectRoot: r, dataRoot: target }, 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    assert.deepEqual(readdirSync(target), ['precious.txt']);
    assert.equal(readFileSync(join(target, 'precious.txt'), 'utf8'), 'keep me');
    assert.equal(icacls(target), aclBefore, 'ACL not rewritten');
  });

  it('the DEFAULT root is not silently recreated over an existing insecure .switchyard-data/private', async () => {
    const r = fakeRoot('default');
    mkdirSync(join(r, '.switchyard-data'));
    mkdirSync(join(r, '.switchyard-data', 'private'));
    writeFileSync(join(r, '.switchyard-data', 'private', 'unowned.txt'), 'x');
    await expectCode({ projectRoot: r }, 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    assert.deepEqual(readdirSync(join(r, '.switchyard-data', 'private')), ['unowned.txt']);
  });

  it('there is no option, flag or data-root value that skips the check (source and behavior)', async () => {
    const src = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'bootstrap', 'secureMain.ts'), 'utf8');
    const main = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'bootstrap', 'main.ts'), 'utf8');
    for (const t of [src, main]) assert.doesNotMatch(t, /sw034|SCRATCH_|testMode|skipAcl|skipAclCheck|insecure|DATA_ROOT_NOT_OWNED/);
    assert.match(src, /assertOrInitializePrivateDataRoot\(/);
    assert.match(src, /verifyPrivateDataFiles\(/);
    assert.equal((src.match(/verifyPrivateDataFiles\(/g) ?? []).length, 1);
    const dist = readFileSync(join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', 'secureMain.js'), 'utf8');
    assert.doesNotMatch(dist, /sw034|SCRATCH_/);
    const r = fakeRoot('flags');
    for (const extra of [{ testMode: true }, { skipAclCheck: true }, { production: false }, { insecure: true }, { allowScratch: true }]) {
      await expectCode({ projectRoot: r, dataRoot: join(r, '.switchyard-dev', 'cache', 'sw034-b02c', 'x'), ...extra }, 'DATA_ROOT_INVALID');
    }
    noTraces(r);
  });
});

describe('SW-040 compiled main.js entry: MY_CENTCOM_DATA_ROOT cannot select an unverified location', () => {
  const rejected = async (env, pattern) => {
    const st = runMain(env);
    const exit = await st.done;
    assert.notEqual(exit.code, 0, 'nonzero exit');
    assert.match(st.err, pattern);
    assert.doesNotMatch(st.out + st.err, /listening|fixture-token|[A-Za-z]:\\/);
    return st;
  };

  it('the legacy scratch prefix and a child of it fail with the data-root code, with all other configuration valid and no fallback', async () => {
    const r = fakeRoot('main-legacy');
    const legacy = join(r, '.switchyard-dev', 'cache', 'sw034-b02c');
    for (const dataRoot of [legacy, join(legacy, 'child')]) {
      await rejected({ MY_CENTCOM_PROJECT_ROOT: r, MY_CENTCOM_DATA_ROOT: dataRoot, PORT: '0' }, /Startup failure: DATA_ROOT_INVALID/);
    }
    noTraces(r);
    assert.equal(existsSync(join(r, '.switchyard-data')), false, 'no fallback to a default private directory');
    // the same configuration with a valid private child is accepted by the same entry (the failure above is the data-root policy)
    const okRoot = join(privRun, 'main-ok');
    const ok = runMain({ MY_CENTCOM_PROJECT_ROOT: ROOT, MY_CENTCOM_DATA_ROOT: okRoot, PORT: '0' });
    try {
      const until = Date.now() + 15000;
      while (!/listening at http:\/\/127\.0\.0\.1:\d+/.test(ok.out) && !ok.exit && Date.now() < until) await new Promise((x) => setTimeout(x, 50));
      assert.match(ok.out, /secure nonexecuting daemon listening/);
      assert.doesNotMatch(icacls(okRoot), /CodexSandboxUsers|Administrators|Everyone|\(I\)/);
    } finally { await ok.stop(); }
  });

  it('the parent, traversal, outside and insecure descendants fail closed at the entry; fixture opt-in variables do not unlock anything', async () => {
    const r = fakeRoot('main-neg');
    mkdirSync(join(r, '.switchyard-data'));
    const insecure = join(r, '.switchyard-data', 'insecure');
    mkdirSync(insecure);
    writeFileSync(join(insecure, 'f.txt'), 'keep');
    const base = { MY_CENTCOM_PROJECT_ROOT: r, PORT: '0' };
    await rejected({ ...base, MY_CENTCOM_DATA_ROOT: join(r, '.switchyard-data') }, /PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED/);
    await rejected({ ...base, MY_CENTCOM_DATA_ROOT: insecure }, /PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED/);
    assert.deepEqual(readdirSync(insecure), ['f.txt']);
    await rejected({ ...base, MY_CENTCOM_DATA_ROOT: join(dirname(r), 'outside-sw040') }, /DATA_ROOT_INVALID/);
    await rejected({ ...base, MY_CENTCOM_DATA_ROOT: r + '\\.switchyard-data\\a\\..\\b' }, /DATA_ROOT_INVALID/);
    await rejected({ ...base, MY_CENTCOM_DATA_ROOT: 'relative' }, /DATA_ROOT_INVALID/);
    await rejected({ ...base, MY_CENTCOM_ALLOW_FIXTURE: '1', MY_CENTCOM_DATA_ROOT: join(r, '.switchyard-dev', 'cache', 'sw034-b02c', 'x') }, /DATA_ROOT_INVALID/);
    await rejected({ ...base, MY_CENTCOM_MODE: 'secure', MY_CENTCOM_DATA_ROOT: join(r, '.switchyard-dev', 'cache', 'sw034-b02c', 'x') }, /DATA_ROOT_INVALID/);
    assert.equal(existsSync(join(r, '.switchyard-dev')), false);
    assert.equal(children.size, 0);
  });
});

describe('SW-040 a valid private descendant starts through the real policy and survives restart', () => {
  it('hardens a new child, creates the database inside it, keeps state and event order across restart, and leaves old scratch alone', async () => {
    const legacyBefore = listing(REAL_LEGACY);
    const dataRoot = join(privRun, 'ledger');
    const mk = async () => { const d = await startSecureDaemon({ projectRoot: ROOT, dataRoot, operationCatalog: createOperationCatalog([{ pluginId: PLUGIN, operationId: OP, effectClass: 'read', verified: true }]) }); started.push(d); return d; };
    const d = await mk();
    const acl = icacls(dataRoot);
    assert.match(acl, /NT AUTHORITY\\SYSTEM:\(OI\)\(CI\)\(F\)/);
    assert.doesNotMatch(acl, /CodexSandboxUsers|Administrators|Everyone|Authenticated Users|BUILTIN\\Users|\(I\)/);
    d.authority.registerApprovedProject('project.disposable', repo);
    const ch = d.authority.issuePairingChallenge(ORIGIN);
    const pr = await call(d.url, 'POST', '/v1/pairing/complete', { headers: { origin: ORIGIN }, body: { schemaVersion: 1, challengeId: ch.challengeId, code: ch.code } });
    assert.equal(pr.status, 200);
    const h = { origin: ORIGIN, authorization: 'Bearer ' + pr.json.bearerToken };
    d.authority.grantOperation(pr.json.principalId, 'project.disposable', PLUGIN, OP, 'read', new Date(Date.now() + 3600e3));
    const body = { schemaVersion: 1, requestId: 'req.sw040', projectId: 'project.disposable', pluginId: PLUGIN, operationId: OP, idempotencyKey: 'idem.sw040', params: { prompt: 'p' }, requestedAt: new Date().toISOString(), requiresUserApproval: true };
    const prep = await call(d.url, 'POST', '/v1/runs/prepare', { headers: h, body });
    assert.equal(prep.status, 202);
    verifyPrivateDataFiles(dataRoot); // database, WAL and SHM as created
    const files = readdirSync(dataRoot);
    assert.ok(files.includes('secure-ledger.db'));
    for (const f of files) assert.doesNotMatch(icacls(join(dataRoot, f)), /CodexSandboxUsers|Administrators|Everyone|BUILTIN\\Users/, f);
    await d.close();

    const events = () => { const c = new DatabaseSync(join(dataRoot, 'secure-ledger.db'), { readOnly: true }); try { return c.prepare('SELECT run_id, sequence_no, state FROM run_events ORDER BY run_id, sequence_no').all().map((x) => ({ ...x })); } finally { c.close(); } };
    const before = events();
    assert.deepEqual(before.map((e) => e.state), ['CREATED', 'AWAITING_USER_APPROVAL']);
    const d2 = await mk();
    assert.equal(d2.recovered, 0);
    const st = await call(d2.url, 'POST', `/v1/runs/${prep.json.runId}/status`, { headers: h, body: { schemaVersion: 1 } });
    assert.equal(st.status, 200);
    assert.equal(st.json.lifecycleState, 'AWAITING_USER_APPROVAL', 'same bearer, same run, same state after restart');
    assert.deepEqual(events(), before, 'event order unchanged by restart');
    await d2.close();
    assert.equal(listing(REAL_LEGACY), legacyBefore, 'the real legacy scratch directory was not touched');
  });
});
