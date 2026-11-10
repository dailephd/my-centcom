import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { install, uninstall, status, cli, createScratchProject, windowsRegistry, callNativeHost } from '../../apps/daemon/dist/bootstrap/setup.js';
import { installPaths, extensionIdFromPublicKeyDer, hostLauncherCmd, HostConfigV1Schema, extensionSourceId, builtExtensionId } from '../../apps/daemon/dist/bootstrap/installLayout.js';
import { windowsDpapi, Sealer, ProtectedSecretError, loadOrCreateDataKey } from '../../apps/daemon/dist/storage/protectedSecrets.js';

/**
 * SW-062 one-time setup (offline): install / update / uninstall / status through the REAL setup code, REAL DPAPI and a REAL private test data root, with the
 * Windows registry replaced by an in-memory port. NO registry value is written by this suite; the only registry access is ONE read-only `reg query` of a
 * key that does not exist. The real HKCU registration is the user's consented step (see the acceptance procedure).
 */

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const PARENT = path.join(ROOT, '.switchyard-data', 'sw062b');
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw062b', 'setup');
const id = crypto.randomBytes(4).toString('hex');
const HOST_KEY = 'HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.my_centcom.bridge';
let dataRoot, extDir, project, p;

function fakeDeps() {
  const reg = new Map(); const out = []; const ops = [];
  return {
    reg, out, ops,
    deps: { dpapi: windowsDpapi, out: (l) => out.push(l), now: Date.now, registry: { query: (k) => reg.get(k), set: (k, v) => { ops.push(['set', k]); reg.set(k, v); }, remove: (k) => { ops.push(['remove', k]); reg.delete(k); } } },
  };
}
const grants = () => { const db = new DatabaseSync(path.join(dataRoot, 'secure-ledger.db'), { readOnly: true }); try { return db.prepare('SELECT plugin_id, operation_id, max_effect_class, consent_mode FROM grants ORDER BY plugin_id').all().map((r) => ({ ...r })); } finally { db.close(); } };

before(() => {
  fs.mkdirSync(PARENT, { recursive: true }); fs.mkdirSync(SCRATCH, { recursive: true });
  dataRoot = path.join(PARENT, `setup-${id}`);
  extDir = path.join(SCRATCH, `ext-${id}`);
  project = createScratchProject(path.join(SCRATCH, `project-${id}`));
  p = installPaths(ROOT, dataRoot);
});
after(() => { for (const d of [dataRoot, extDir, path.join(SCRATCH, `project-${id}`)]) { try { fs.rmSync(d, { recursive: true, force: true, maxRetries: 6, retryDelay: 300 }); } catch { /* next run */ } } });

describe('SW-062 setup: install, registration consent, update, uninstall', () => {
  let first;
  it('install WITHOUT consent writes the pinned files but never touches the registry; it says exactly what it would run', { timeout: 180000 }, async () => {
    const f = fakeDeps();
    first = await install(ROOT, { approvedProjectRoot: project, projectId: 'project.setup', operations: [], devSmokeBenign: true, registerNativeHost: true, consent: false, dataRoot, extensionOutDir: extDir }, f.deps);
    assert.equal(first.registered, false); assert.deepEqual(f.ops, [], 'no registry write without --consent');
    assert.ok(f.out.some((l) => l.startsWith('REGISTRY NOT_CHANGED') && l.includes(`reg add "${HOST_KEY}"`)), f.out.join('\n'));
    // the extension id is derived from the pinned key; the host manifest allows exactly that one origin, never a wildcard
    const m = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    assert.equal(extensionIdFromPublicKeyDer(Buffer.from(m.key, 'base64')), first.extensionId);
    assert.deepEqual([...m.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    assert.deepEqual(m.host_permissions, ['http://127.0.0.1/*']);
    // SW-065 build identity: the build script's stamp and the daemon's source id are two implementations of ONE algorithm; they must agree, or `status`
    // would call a fresh build stale (or, worse, a stale build current). Chrome shows version_name in chrome://extensions.
    assert.match(m.version_name, /^0\.3\.0 build [a-f0-9]{12}$/);
    assert.equal(builtExtensionId(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8')), extensionSourceId(ROOT));
    assert.equal(builtExtensionId(JSON.stringify({ version: '0.3.0' })), undefined, 'a pre-SW-065 (unstamped) build is never taken for current');
    const hm = JSON.parse(fs.readFileSync(p.hostManifest, 'utf8'));
    assert.deepEqual(hm, { name: 'com.my_centcom.bridge', description: hm.description, path: p.hostLauncher, type: 'stdio', allowed_origins: [`chrome-extension://${first.extensionId}/`] });
    assert.equal(JSON.stringify(hm).includes('*'), false);
    const cfg = HostConfigV1Schema.parse(JSON.parse(fs.readFileSync(p.hostConfig, 'utf8')));
    assert.equal(fs.readFileSync(p.hostLauncher, 'utf8'), hostLauncherCmd(cfg.nodeExe, p.nativeHostEntry, p.hostConfig));
    assert.equal(cfg.extensionOrigin, `chrome-extension://${first.extensionId}`);
    assert.deepEqual(grants(), [{ plugin_id: 'plugin.benign-smoke', operation_id: 'op.echo', max_effect_class: 'read', consent_mode: 'RUN_CLICK' }]);
    // the installed host really answers the installed extension id
    assert.deepEqual(await callNativeHost(p.nativeHostEntry, p.hostConfig, cfg.extensionOrigin, { v: 1, type: 'PING' }), { v: 1, ok: true, type: 'PONG', installed: true, hostVersion: cfg.hostVersion });
  });

  it('install WITH --register-native-host --consent sets exactly ONE HKCU value pointing at the pinned manifest', { timeout: 180000 }, async () => {
    const f = fakeDeps();
    const r = await install(ROOT, { operations: [], registerNativeHost: true, consent: true, dataRoot, extensionOutDir: extDir }, f.deps, 'update');
    assert.equal(r.registered, true); assert.deepEqual(f.ops, [['set', HOST_KEY]]); assert.equal(f.reg.get(HOST_KEY), p.hostManifest);
    assert.equal(r.installationId, first.installationId, 'update keeps the installation');
    assert.equal(r.extensionId, first.extensionId, 'and the extension id');
  });

  it('update keeps grants exactly (never widened) and re-pins the daemon; status is redacted', { timeout: 180000 }, async () => {
    const before = grants();
    const f = fakeDeps(); f.reg.set(HOST_KEY, p.hostManifest);
    await install(ROOT, { operations: [], dataRoot, extensionOutDir: extDir }, f.deps, 'update');
    assert.deepEqual(grants(), before);
    const s = status(ROOT, f.deps, dataRoot);
    assert.equal(s.installed, 'YES'); assert.equal(s.registry, 'REGISTERED'); assert.equal(s.daemonPinned, 'MATCH'); assert.equal(s.daemon, 'NOT_RUNNING');
    const cfgText = fs.readFileSync(p.hostConfig, 'utf8');
    const secretHint = JSON.parse(cfgText).protectedSecretB64;
    assert.equal(JSON.stringify(s).includes(secretHint.slice(0, 20)), false, 'status never prints the protected secret');
  });

  it('a non-read operation cannot receive a RUN_CLICK grant through setup', { timeout: 120000 }, async () => {
    const f = fakeDeps();
    await assert.rejects(install(ROOT, { operations: [{ pluginId: 'plugin.unknown', operationId: 'op.write' }], dataRoot, extensionOutDir: extDir }, f.deps, 'update'), (e) => e.code === 'GRANT_REFUSED');
  });

  it('uninstall without consent revokes the installation and removes host files but leaves the registry; with consent it removes the key', { timeout: 120000 }, async () => {
    const f = fakeDeps(); f.reg.set(HOST_KEY, p.hostManifest);
    await uninstall(ROOT, { consent: false, dataRoot }, f.deps);
    assert.equal(fs.existsSync(p.hostConfig), false); assert.equal(fs.existsSync(p.hostManifest), false); assert.deepEqual(f.ops, []);
    const db = new DatabaseSync(path.join(dataRoot, 'secure-ledger.db'), { readOnly: true });
    try { assert.notEqual(db.prepare('SELECT revoked_at FROM installations WHERE installation_id=?').get(first.installationId).revoked_at, null); } finally { db.close(); }
    await uninstall(ROOT, { consent: true, dataRoot }, f.deps);
    assert.deepEqual(f.ops, [['remove', HOST_KEY]]); assert.equal(f.reg.has(HOST_KEY), false);
  });

  it('the CLI plan command changes nothing and names the exact registry command', async () => {
    const f = fakeDeps();
    assert.equal(await cli(['plan'], f.deps), 0);
    assert.ok(f.out.some((l) => l.includes(`reg add "${HOST_KEY}"`))); assert.deepEqual(f.ops, []);
    assert.equal(await cli(['frobnicate'], f.deps), 1);
  });

  it('the real registry adapter answers a read-only query for an absent key as undefined (no value is ever written by tests)', () => {
    assert.equal(windowsRegistry.query('HKCU\\Software\\my-centcom-sw062-test-absent-key'), undefined);
  });
});

describe('SW-062 schema migration 6 -> 7 (real SQLite)', () => {
  it('a genuine v6 database keeps every row; legacy grants become LOCAL_CONFIRM; RUN_CLICK is unrepresentable for a non-read grant; grant scope is immutable', async () => {
    const { SqliteLedger, MIGRATION_V7_SQL } = await import('../../apps/daemon/dist/storage/sqliteLedger.js');
    const dir = path.join(SCRATCH, `mig-${id}`); fs.mkdirSync(dir, { recursive: true });
    const f = path.join(dir, 'v6.db');
    try {
      new SqliteLedger(f).close();
      const r = new DatabaseSync(f);
      // shape the database back to v6 exactly (drop only the v7 artefacts), then put real v6 data in
      r.exec('DROP TABLE coding_actions; DROP TABLE coding_results; DROP TABLE coding_events; DROP TABLE coding_proposals; DROP TABLE coding_grants; DROP TABLE execution_evidence_events; DROP TABLE execution_evidence; DROP TABLE execution_telemetry_probe; DROP TABLE return_targets; DROP TABLE return_receipts; DROP TABLE workflow_preferences; DROP TABLE capture_snapshots; DROP TABLE installations; DROP TRIGGER grants_run_click_read_only_insert; DROP TRIGGER grants_consent_immutable; ALTER TABLE grants DROP COLUMN consent_mode; PRAGMA user_version=6');
      r.exec("INSERT INTO projects VALUES ('project.m','C:\\\\m','2026-01-01T00:00:00.000Z'); INSERT INTO principals VALUES ('prin.m','chrome-extension://" + 'a'.repeat(32) + "','" + 'b'.repeat(64) + "','2099-01-01T00:00:00.000Z',1); INSERT INTO grants VALUES ('grant.m','prin.m','project.m','plugin.m','op.m','read','2099-01-01T00:00:00.000Z',1)");
      r.close();
      assert.ok(MIGRATION_V7_SQL.includes('CREATE TABLE installations'));
      const l = new SqliteLedger(f);
      try {
        assert.deepEqual(l.findGrants('prin.m', 'project.m', 'plugin.m', 'op.m').map((g) => [g.grantId, g.maxEffectClass, g.consentMode]), [['grant.m', 'read', 'LOCAL_CONFIRM']]);
        assert.throws(() => l.insertGrant({ grantId: 'grant.x', principalId: 'prin.m', projectId: 'project.m', pluginId: 'p', operationId: 'o', maxEffectClass: 'write_project', expiresAtIso: '2099-01-01T00:00:00.000Z', requiresConfirmation: true, consentMode: 'RUN_CLICK' }), /RUN_CLICK_READ_ONLY/);
      } finally { l.close(); }
      const c = new DatabaseSync(f);
      try {
        assert.equal(c.prepare('PRAGMA user_version').get().user_version, 12);
        assert.throws(() => c.exec("UPDATE grants SET max_effect_class='destructive' WHERE grant_id='grant.m'"), /GRANT_SCOPE_IMMUTABLE/);
        assert.throws(() => c.exec("UPDATE grants SET consent_mode='RUN_CLICK' WHERE grant_id='grant.m'"), /GRANT_SCOPE_IMMUTABLE/);
      } finally { c.close(); }
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe('SW-062 at-rest protection', () => {
  it('AES-GCM sealing fails closed on tampering or a different key; DPAPI blobs from this user round-trip', () => {
    const k = crypto.randomBytes(32);
    const s = new Sealer(k);
    const sealed = s.seal({ text: 'canary-secret-text' });
    assert.equal(Buffer.from(sealed).includes(Buffer.from('canary')), false);
    assert.deepEqual(s.open(sealed), { text: 'canary-secret-text' });
    const bad = Buffer.from(sealed); bad[bad.length - 1] ^= 1;
    assert.throws(() => s.open(bad), (e) => e instanceof ProtectedSecretError && e.code === 'SEAL_INVALID');
    assert.throws(() => new Sealer(crypto.randomBytes(32)).open(sealed), (e) => e.code === 'SEAL_INVALID');
    const blob = windowsDpapi.protect(Buffer.from('x'.repeat(40)));
    assert.equal(blob.includes(Buffer.from('xxxxxxxx')), false);
    assert.equal(windowsDpapi.unprotect(blob).toString(), 'x'.repeat(40));
  });
  it('a data key that DPAPI refuses is never silently regenerated', () => {
    const dir = path.join(SCRATCH, `key-${id}`);
    fs.mkdirSync(path.join(dir, 'keys'), { recursive: true });
    try {
      fs.writeFileSync(path.join(dir, 'keys', 'data-key.dpapi'), Buffer.from('not a dpapi blob'));
      assert.throws(() => loadOrCreateDataKey(dir), (e) => e.code === 'DPAPI_FAILED');
      assert.equal(fs.readFileSync(path.join(dir, 'keys', 'data-key.dpapi'), 'utf8'), 'not a dpapi blob');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
