import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';
import { startSecureDaemon } from '../../apps/daemon/dist/bootstrap/secureMain.js';

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
// SW-040: repos live in task scratch; data roots must be verified-private children of .switchyard-data.
const BASE = join(ROOT, '.switchyard-dev', 'cache', 'sw040');
const PRIVATE_BASE = join(ROOT, '.switchyard-data', 'sw040');
const ORIGIN = 'chrome-extension://' + 'c'.repeat(32);
const PLUGIN = 'plugin.b02-neutral';
const defs = () => [
  { pluginId: PLUGIN, operationId: 'op.read', effectClass: 'read', verified: true },
  { pluginId: PLUGIN, operationId: 'op.write', effectClass: 'write_project', verified: true },
  { pluginId: PLUGIN, operationId: 'op.noconfirm', effectClass: 'read', verified: true },
  { pluginId: PLUGIN, operationId: 'op.expired', effectClass: 'read', verified: true },
];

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

describe('SW-034 operation catalog (unit)', () => {
  it('default catalog is empty and resolves nothing', () => {
    const c = createOperationCatalog();
    assert.equal(c.size, 0);
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.read' }), undefined);
    assert.equal(createOperationCatalog([]).size, 0);
  });

  it('resolves exact definitions only; unknown, cross-plugin and malformed lookups are undefined', () => {
    const c = createOperationCatalog(defs());
    assert.deepEqual(c.resolve({ pluginId: PLUGIN, operationId: 'op.read' }), { effectClass: 'read', verified: true });
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.write' }).effectClass, 'write_project');
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.unknown' }), undefined);
    assert.equal(c.resolve({ pluginId: 'plugin.other', operationId: 'op.read' }), undefined, 'cross-plugin mismatch');
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'OP.READ' }), undefined, 'case-sensitive');
    assert.equal(c.resolve({ pluginId: PLUGIN }), undefined);
    assert.equal(c.resolve(null), undefined);
    assert.equal(c.resolve({ pluginId: ['x'], operationId: 'op.read' }), undefined);
  });

  it('rejects duplicate, conflicting, malformed, unknown-effect and unverified definitions at construction', () => {
    const base = { pluginId: PLUGIN, operationId: 'op.a', effectClass: 'read', verified: true };
    assert.throws(() => createOperationCatalog([base, { ...base }]), /duplicate/);
    assert.throws(() => createOperationCatalog([base, { ...base, effectClass: 'destructive' }]), /duplicate/);
    for (const bad of ['', ' x', 'x y', '../x', 'a'.repeat(129), 'x/y', 7, null, undefined]) {
      assert.throws(() => createOperationCatalog([{ ...base, operationId: bad }]), /malformed operationId/, String(bad));
      assert.throws(() => createOperationCatalog([{ ...base, pluginId: bad }]), /malformed pluginId/, String(bad));
    }
    for (const bad of ['READ', 'execute', '', undefined, 1]) {
      assert.throws(() => createOperationCatalog([{ ...base, effectClass: bad }]), /unknown effect class/, String(bad));
    }
    for (const bad of [false, 'true', 1, undefined]) {
      assert.throws(() => createOperationCatalog([{ ...base, verified: bad }]), /not verified/, String(bad));
    }
    assert.throws(() => createOperationCatalog('nope'), /array/);
    assert.throws(() => createOperationCatalog([null]), /object/);
  });

  it('is immutable after construction: input mutation and returned-object mutation cannot change later answers', () => {
    const input = defs();
    const c = createOperationCatalog(input);
    input[0].effectClass = 'destructive';
    input[1].effectClass = 'read';
    input.push({ pluginId: PLUGIN, operationId: 'op.injected', effectClass: 'read', verified: true });
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.read' }).effectClass, 'read');
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.write' }).effectClass, 'write_project');
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.injected' }), undefined);
    const got = c.resolve({ pluginId: PLUGIN, operationId: 'op.write' });
    got.effectClass = 'read';
    assert.equal(c.resolve({ pluginId: PLUGIN, operationId: 'op.write' }).effectClass, 'write_project');
    assert.ok(Object.isFrozen(c));
    assert.throws(() => { 'use strict'; c.size = 99; }, TypeError);
    assert.equal(c.size, 4);
  });
});

describe('SW-034 catalog + C03 grant decision through the real secure daemon (TEST SETUP uses trusted in-process hooks)', () => {
  let dir, pdir, repo, daemon, token, principalId;
  const hdr = () => ({ origin: ORIGIN, authorization: 'Bearer ' + token });
  const body = (op, over = {}) => ({
    schemaVersion: 1, requestId: 'req.' + op + randomBytes(3).toString('hex'), projectId: 'project.disposable',
    pluginId: PLUGIN, operationId: op, idempotencyKey: 'idem.' + op + randomBytes(3).toString('hex'),
    params: { prompt: 'hello' }, requestedAt: new Date().toISOString(), requiresUserApproval: true, ...over,
  });
  const dbCount = (table) => {
    const db = new DatabaseSync(join(pdir, 'data', 'secure-ledger.db'), { readOnly: true });
    try { return db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n; } finally { db.close(); }
  };

  before(async () => {
    mkdirSync(BASE, { recursive: true });
    mkdirSync(PRIVATE_BASE, { recursive: true });
    const id = randomBytes(6).toString('hex');
    dir = join(BASE, 'catalog-' + id);
    pdir = join(PRIVATE_BASE, 'catalog-' + id);
    mkdirSync(dir);
    mkdirSync(pdir);
    writeFileSync(join(dir, '.sw040-owner'), 'owned by b02-operation-catalog.test.mjs\n', { flag: 'wx' });
    writeFileSync(join(pdir, '.sw040-owner'), 'owned by b02-operation-catalog.test.mjs\n', { flag: 'wx' });
    repo = join(dir, 'repo');
    mkdirSync(repo);
    execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
    daemon = await startSecureDaemon({ projectRoot: ROOT, dataRoot: join(pdir, 'data'), operationCatalog: createOperationCatalog(defs()) });
    daemon.authority.registerApprovedProject('project.disposable', repo);
    const ch = daemon.authority.issuePairingChallenge(ORIGIN);
    const r = await call(daemon.url, 'POST', '/v1/pairing/complete', { headers: { origin: ORIGIN }, body: { schemaVersion: 1, challengeId: ch.challengeId, code: ch.code } });
    assert.equal(r.status, 200);
    token = r.json.bearerToken; principalId = r.json.principalId;
    const hour = new Date(Date.now() + 3600e3);
    daemon.authority.grantOperation(principalId, 'project.disposable', PLUGIN, 'op.read', 'read', hour);
    daemon.authority.grantOperation(principalId, 'project.disposable', PLUGIN, 'op.write', 'write_project', hour);
    daemon.authority.grantOperation(principalId, 'project.disposable', PLUGIN, 'op.noconfirm', 'read', hour, false);
    daemon.authority.grantOperation(principalId, 'project.disposable', PLUGIN, 'op.expired', 'read', new Date(Date.now() - 1000));
  });
  after(async () => {
    try { await daemon?.close(); } finally {
      for (const d of [dir, pdir]) if (d && existsSync(join(d, '.sw040-owner'))) rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    }
  });

  it('the one exact verified read operation with an active confirming grant is admitted', async () => {
    const r = await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.read') });
    assert.equal(r.status, 202);
    assert.equal(dbCount('run_intents'), 1);
    assert.equal(dbCount('run_events'), 2);
  });

  it('denials create no run and no event: unknown op, write class, requires_confirmation=false, expired grant, forged effect fields', async () => {
    const runs = dbCount('run_intents'), events = dbCount('run_events');
    assert.equal((await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.unknown') })).status, 403);
    assert.equal((await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.write') })).status, 403, 'catalog says write_project: not admitted even with a matching grant');
    assert.equal((await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.noconfirm') })).status, 403);
    assert.equal((await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.expired') })).status, 403);
    for (const forged of [{ effectClass: 'read' }, { verified: true }, { grant: 'x' }, { operationEffect: { effectClass: 'read', verified: true } }]) {
      const r = await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.write', forged) });
      assert.ok(r.status >= 400 && r.status < 500, 'forged ' + JSON.stringify(forged) + ' -> ' + r.status);
    }
    const crossPlugin = await call(daemon.url, 'POST', '/v1/runs/prepare', { headers: hdr(), body: body('op.read', { pluginId: 'plugin.other' }) });
    assert.equal(crossPlugin.status, 403);
    assert.equal(dbCount('run_intents'), runs, 'no run created by any denial');
    assert.equal(dbCount('run_events'), events, 'no event created by any denial');
  });

  it('a grant alone does not admit an operation the catalog does not define, and an empty catalog admits nothing', async () => {
    const empty = await startSecureDaemon({ projectRoot: ROOT, dataRoot: join(pdir, 'data-empty') });
    try {
      assert.equal(empty.recovered, 0);
      empty.authority.registerApprovedProject('project.disposable', repo);
      const ch = empty.authority.issuePairingChallenge(ORIGIN);
      const p = await call(empty.url, 'POST', '/v1/pairing/complete', { headers: { origin: ORIGIN }, body: { schemaVersion: 1, challengeId: ch.challengeId, code: ch.code } });
      assert.equal(p.status, 200);
      empty.authority.grantOperation(p.json.principalId, 'project.disposable', PLUGIN, 'op.read', 'read', new Date(Date.now() + 3600e3));
      const r = await call(empty.url, 'POST', '/v1/runs/prepare', { headers: { origin: ORIGIN, authorization: 'Bearer ' + p.json.bearerToken }, body: body('op.read') });
      assert.equal(r.status, 403);
    } finally { await empty.close(); }
  });
});
