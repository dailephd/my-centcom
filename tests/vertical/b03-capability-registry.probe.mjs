import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, symlinkSync, rmdirSync, readFileSync, readdirSync, renameSync, utimesSync, statSync, openSync, writeSync, closeSync } from 'node:fs';
import { join, resolve, dirname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';

/**
 * SW-042 C04 identity probe on the real filesystem (Windows). Nothing here starts a process: executables are task-owned
 * text/binary-ish files that are only read, plus the installed Node binary which is hashed READ-ONLY (never run).
 * A passing probe shows that the pinned file identity is re-checked and that byte, file-id and path changes are
 * detected. It does NOT show behavior, safety, enablement, authorization, OS write confinement, or that no change
 * can happen between a successful check and a later process start (TOCTOU_NOT_VERIFIED).
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw042');
const sha = (buf) => createHash('sha256').update(buf).digest('hex');
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

let run;
const op = (id) => ({
  id, name: id, description: 'declared ' + id, effectClass: 'read', inputSchema: { type: 'object' },
  executablePolicy: { executable: 'tool.exe', args: [], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
  timeoutMs: 1000, outputBounds: { maxOutputBytes: 1024 }, projectCwdRequired: false,
});
const man = (id) => ({ schemaVersion: 1, id, kind: 'command', name: id, version: '1', description: 'declared', state: 'registered', operations: { 'op.read': op('op.read') } });
const J = (m) => JSON.stringify(m);
let counter = 0;
const fresh = (bytes) => {
  counter += 1;
  const dir = join(run, 'case' + counter);
  mkdirSync(dir);
  const exe = join(dir, 'tool.exe');
  writeFileSync(exe, bytes);
  return { dir, exe };
};

before(() => {
  const inside = (p, d) => p.toLowerCase().startsWith((d + sep).toLowerCase()) || p.toLowerCase() === d.toLowerCase();
  assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} (got ${os.tmpdir()})`);
  assert.ok(existsSync(join(SCRATCH, '.sw042-owner')), 'task-owned SW-042 scratch root must exist');
  run = join(SCRATCH, 'pv-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw042-owner'), 'owned by b03-capability-registry.probe.mjs\n', { flag: 'wx' });
});
after(() => {
  if (run && existsSync(join(run, '.sw042-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-042 pinned executable identity on the real filesystem (read-only; nothing is ever started)', () => {
  it('pins the installed Node binary by READING it: SHA-256 equals an independent hash, revalidation passes, no process is created', async () => {
    const before = procWraps();
    const node = realpathSync.native(process.execPath);
    const r = createVerifiedCapabilityRegistry();
    const base = node.split(sep).pop();
    const m = man('plugin.node-identity');
    m.operations['op.read'].executablePolicy.executable = base;
    const rec = await r.register({ manifestJson: J(m), executablePath: node });
    assert.equal(rec.executable.sha256, sha(readFileSync(node)));
    assert.equal(rec.executable.sizeBytes, statSync(node).size);
    assert.equal(rec.executable.canonicalPath.toLowerCase(), node.toLowerCase());
    const again = await r.revalidate('plugin.node-identity');
    assert.equal(again.ok, true);
    assert.equal(again.record, rec);
    assert.equal(rec.status.capabilitiesVerified, false);
    assert.equal(rec.status.execution, 'NOT_AVAILABLE_IN_C04');
    assert.equal(procWraps(), before, 'no child-process handle was created');
  });

  it('hashes correctly across many read chunks (multi-megabyte file) and agrees with an independent digest', async () => {
    const bytes = randomBytes(3 * 1024 * 1024 + 123);
    const { exe } = fresh(bytes);
    const r = createVerifiedCapabilityRegistry();
    const rec = await r.register({ manifestJson: J(man('plugin.big')), executablePath: exe });
    assert.equal(rec.executable.sha256, sha(bytes));
    assert.equal(rec.executable.sizeBytes, bytes.length);
  });

  it('detects a same-size byte change even when the modification time is restored', async () => {
    const original = Buffer.from('MZ-fixture-0123456789-abcdefghij\n');
    const { exe } = fresh(original);
    const st = statSync(exe);
    const r = createVerifiedCapabilityRegistry();
    await r.register({ manifestJson: J(man('plugin.flip')), executablePath: exe });
    assert.equal((await r.revalidate('plugin.flip')).ok, true);
    const changed = Buffer.from(original);
    changed[10] ^= 0x01;
    assert.equal(changed.length, original.length);
    const fd = openSync(exe, 'r+');
    writeSync(fd, changed, 0, changed.length, 0);
    closeSync(fd);
    utimesSync(exe, st.atime, st.mtime); // timestamp and size are unchanged; only the content differs
    assert.equal(statSync(exe).size, st.size);
    const res = await r.revalidate('plugin.flip');
    assert.deepEqual({ ...res }, { ok: false, reason: 'EXECUTABLE_CHANGED' });
    assert.equal((await r.inspectOperation('plugin.flip', 'op.read')).ok, false);
    // restoring the exact original bytes makes the same file pass again: identity is content plus file id, not history
    const fd2 = openSync(exe, 'r+');
    writeSync(fd2, original, 0, original.length, 0);
    closeSync(fd2);
    assert.equal((await r.revalidate('plugin.flip')).ok, true);
  });

  it('detects a replaced file (new file id, identical bytes) and a renamed-away or deleted file', async () => {
    const bytes = Buffer.from('replacement-fixture-bytes\n');
    const { dir, exe } = fresh(bytes);
    const r = createVerifiedCapabilityRegistry();
    await r.register({ manifestJson: J(man('plugin.swap')), executablePath: exe });
    const incoming = join(dir, 'incoming.bin');
    writeFileSync(incoming, bytes);
    renameSync(exe, join(dir, 'old.bin')); // the original still exists, so the new file cannot reuse its file id
    renameSync(incoming, exe);
    const swapped = await r.revalidate('plugin.swap');
    assert.deepEqual({ ...swapped }, { ok: false, reason: 'EXECUTABLE_CHANGED' }, 'identical bytes, different file: fail closed');
    renameSync(exe, join(dir, 'gone.bin'));
    assert.deepEqual({ ...(await r.revalidate('plugin.swap')) }, { ok: false, reason: 'EXECUTABLE_MISSING' });
    assert.deepEqual({ ...(await r.inspectOperation('plugin.swap', 'op.read')) }, { ok: false, reason: 'EXECUTABLE_MISSING' });
  });

  it('detects a pinned directory replaced by a junction, and a path that now resolves elsewhere', async () => {
    const { dir, exe } = fresh(Buffer.from('junction-fixture\n'));
    const r = createVerifiedCapabilityRegistry();
    await r.register({ manifestJson: J(man('plugin.junction')), executablePath: exe });
    const moved = dir + '-moved';
    renameSync(dir, moved);
    symlinkSync(moved, dir, 'junction'); // the pinned canonical path now goes through a junction to the very same bytes
    const res = await r.revalidate('plugin.junction');
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'EXECUTABLE_MISSING');
    rmdirSync(dir);
  });

  it('re-checks the manifest source when one is supplied: any semantic change or garbage is MANIFEST_CHANGED, whitespace and key order are not', async () => {
    const { exe } = fresh(Buffer.from('manifest-recheck\n'));
    const r = createVerifiedCapabilityRegistry();
    const m = man('plugin.recheck');
    await r.register({ manifestJson: J(m), executablePath: exe });
    assert.equal((await r.revalidate('plugin.recheck', { currentManifestJson: JSON.stringify(m, null, 3) })).ok, true);
    assert.equal((await r.revalidate('plugin.recheck', { currentManifestJson: J({ ...m, version: '2' }) })).reason, 'MANIFEST_CHANGED');
    assert.equal((await r.revalidate('plugin.recheck', { currentManifestJson: J({ ...m, state: 'enabled' }) })).reason, 'MANIFEST_CHANGED');
    assert.equal((await r.revalidate('plugin.recheck', { currentManifestJson: '{' })).reason, 'MANIFEST_CHANGED');
    assert.equal((await r.revalidate('plugin.recheck', { currentManifestJson: 5 })).reason, 'MANIFEST_CHANGED');
    assert.equal((await r.inspectOperation('plugin.recheck', 'op.read', { currentManifestJson: J({ ...m, description: 'x' }) })).reason, 'MANIFEST_CHANGED');
    assert.equal((await r.revalidate('plugin.missing')).reason, 'UNKNOWN_PLUGIN');
  });

  it('serializes concurrent registrations: identical ones share one record, conflicting ones lose deterministically', async () => {
    const { exe } = fresh(Buffer.from('concurrency-fixture\n'));
    const r = createVerifiedCapabilityRegistry();
    const same = await Promise.all(Array.from({ length: 6 }, () => r.register({ manifestJson: J(man('plugin.same')), executablePath: exe })));
    assert.ok(same.every((x) => x === same[0]));
    assert.equal(r.list().length, 1);
    const m1 = man('plugin.race');
    const m2 = { ...man('plugin.race'), version: '9' };
    const settled = await Promise.allSettled([
      r.register({ manifestJson: J(m1), executablePath: exe }),
      r.register({ manifestJson: J(m2), executablePath: exe }),
      r.register({ manifestJson: J(m2), executablePath: exe }),
    ]);
    assert.equal(settled[0].status, 'fulfilled', 'the first submitted registration wins');
    assert.equal(settled[1].status, 'rejected');
    assert.equal(settled[1].reason.code, 'PLUGIN_CONFLICT');
    assert.equal(settled[2].reason.code, 'PLUGIN_CONFLICT');
    assert.equal(r.get('plugin.race').version, '1');
  });

  it('registration and revalidation never modify the pinned file or add anything to its directory', async () => {
    const { dir, exe } = fresh(Buffer.from('read-only-fixture\n'));
    const before = JSON.stringify([statSync(exe).size, statSync(exe).mtimeMs, readFileSync(exe, 'utf8')]);
    const r = createVerifiedCapabilityRegistry();
    await r.register({ manifestJson: J(man('plugin.ro')), executablePath: exe });
    await r.revalidate('plugin.ro');
    assert.equal(JSON.stringify([statSync(exe).size, statSync(exe).mtimeMs, readFileSync(exe, 'utf8')]), before);
    assert.deepEqual(readdirSync(dir), ['tool.exe']);
  });
});
