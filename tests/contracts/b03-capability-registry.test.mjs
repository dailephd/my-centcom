import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, symlinkSync, rmdirSync, readFileSync, readdirSync, copyFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import {
  createVerifiedCapabilityRegistry, fingerprintManifest, CapabilityRegistryError, MAX_MANIFEST_BYTES,
} from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';

/**
 * SW-042 B03-B contract tests for the nonexecuting C04 registry. Executables are small TEXT files that are never
 * run (nothing in C04 or in these tests starts a process). "Pinned" means: the file's canonical path, SHA-256,
 * size and file id were recorded and are re-checked on demand. It does NOT mean the file is safe, behaves as
 * declared, is enabled, or is authorized.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw042');
const SRC = join(ROOT, 'apps', 'daemon', 'src', 'plugins', 'registry', 'verifiedCapabilityRegistry.ts');
const sha = (buf) => createHash('sha256').update(buf).digest('hex');
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

let run, bin, exeA, exeB, exeC;

const op = (id, over = {}) => ({
  id, name: id, description: 'declared ' + id, effectClass: 'read', inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
  executablePolicy: { executable: 'tool-a.exe', args: ['--flag'], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
  timeoutMs: 5000, outputBounds: { maxOutputBytes: 1024 }, projectCwdRequired: true, ...over,
});
const man = (id, over = {}, ops) => ({
  schemaVersion: 1, id, kind: 'command', name: id, version: '1.0.0', description: 'declared ' + id, state: 'registered',
  operations: ops ?? { 'op.read': op('op.read') }, ...over,
});
const J = (m) => JSON.stringify(m);
const code = async (fn) => { try { await fn(); } catch (e) { return e instanceof CapabilityRegistryError && e.message === e.code ? e.code : 'OTHER:' + e?.message; } return 'NO_ERROR'; };
const reg = (o) => createVerifiedCapabilityRegistry(o);
const rejects = async (registry, input, expected) => {
  assert.equal(await code(() => registry.register(input)), expected);
  assert.equal(registry.list().length, 0, 'a rejected registration leaves no record');
};

before(() => {
  assert.ok(existsSync(join(SCRATCH, '.sw042-owner')), 'task-owned SW-042 scratch root must exist');
  run = join(SCRATCH, 'ct-' + randomBytes(5).toString('hex'));
  bin = join(run, 'bin');
  mkdirSync(run);
  mkdirSync(bin);
  writeFileSync(join(run, '.sw042-owner'), 'owned by b03-capability-registry.test.mjs\n', { flag: 'wx' });
  exeA = join(bin, 'tool-a.exe');
  exeB = join(bin, 'tool-b.exe');
  exeC = join(bin, 'tool-a.exe.evil');
  writeFileSync(exeA, 'not a real executable A (text, never run)\n');
  writeFileSync(exeB, 'not a real executable B (text, never run)\n');
  writeFileSync(exeC, 'prefix confusion fixture\n');
});
after(() => {
  for (const j of ['junction-bin']) { try { rmdirSync(join(run, j)); } catch { /* absent */ } }
  if (run && existsSync(join(run, '.sw042-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-042 provider-neutral registration and the declared / pinned / verified / enabled / authorized separation', () => {
  it('registers a command plugin and an agent plugin through the same code; records are frozen and ordered', async () => {
    const r = reg();
    const cmd = await r.register({ manifestJson: J(man('plugin.cmd-one', {}, { 'op.b': op('op.b'), 'op.a': op('op.a', { effectClass: 'write_project' }) })), executablePath: exeA });
    const agent = await r.register({
      manifestJson: J(man('plugin.agent-one', { kind: 'agent', capabilities: { supportsSession: true, supportsApproval: false, supportsResume: false, supportsStreaming: true } },
        { 'agent.run': op('agent.run', { executablePolicy: { executable: exeB, args: [], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] } }) })),
      executablePath: exeB,
    });
    assert.deepEqual(r.list().map((x) => x.pluginId), ['plugin.cmd-one', 'plugin.agent-one']);
    assert.deepEqual(cmd.operations.map((o) => o.operationId), ['op.b', 'op.a'], 'declaration order is kept');
    assert.equal(cmd.operations[1].effectClass, 'write_project');
    assert.equal(agent.kind, 'agent');
    assert.deepEqual(agent.declaredDriverCapabilities, { supportsSession: true, supportsApproval: false, supportsResume: false, supportsStreaming: true });
    assert.equal(cmd.declaredDriverCapabilities, null);
    for (const rec of [cmd, agent]) {
      assert.ok(Object.isFrozen(rec) && Object.isFrozen(rec.executable) && Object.isFrozen(rec.operations) && Object.isFrozen(rec.operations[0]) && Object.isFrozen(rec.status));
      assert.equal(r.get(rec.pluginId), rec);
    }
    assert.equal(r.get('plugin.unknown'), undefined);
    assert.equal(r.get(5), undefined);
  });

  it('a registered, identity-pinned, declared plugin is NOT verified, enabled, selectable, authorized or runnable', async () => {
    const r = reg();
    const rec = await r.register({ manifestJson: J(man('plugin.status')), executablePath: exeA });
    assert.deepEqual({ ...rec.status }, {
      state: 'registered', identityPinned: true, capabilitiesDeclared: true, capabilitiesVerified: false, capabilityProbe: 'NOT_PERFORMED',
      selection: 'DISABLED', authorization: 'UNAUTHORIZED', execution: 'NOT_AVAILABLE_IN_C04', spawnRace: 'TOCTOU_NOT_VERIFIED', osContainment: 'NOT_VERIFIED',
    });
    for (const o of rec.operations) { assert.equal(o.declared, true); assert.equal(o.verified, false); }
    // the registry surface offers no way to enable, authorize, resolve for execution, probe, run or replace
    assert.deepEqual(Object.keys(r).sort(), ['get', 'inspectOperation', 'list', 'register', 'revalidate']);
    for (const k of Object.keys(rec)) assert.doesNotMatch(k, /token|permission|spawn|run$|enabled|authorized$/i);
    assert.ok(!('resolve' in r));
  });

  it('refuses every attempt to promote trust: manifest state, caller flags and extra register inputs', async () => {
    const r = reg();
    for (const state of ['verified', 'enabled', 'authorized']) await rejects(r, { manifestJson: J(man('plugin.p', { state })), executablePath: exeA }, 'MANIFEST_TRUST_PROMOTION');
    await rejects(r, { manifestJson: J(man('plugin.p', { state: 'bogus' })), executablePath: exeA }, 'MANIFEST_INVALID');
    await rejects(r, { manifestJson: J(man('plugin.p', { state: undefined })), executablePath: exeA }, 'MANIFEST_INVALID');
    for (const extra of [{ enabled: true }, { verified: true }, { authorized: true }, { state: 'enabled' }, { capabilitiesVerified: true }, { grant: 'x' }]) {
      await rejects(r, { manifestJson: J(man('plugin.p')), executablePath: exeA, ...extra }, 'REGISTER_INPUT_INVALID');
    }
    for (const bad of [null, undefined, 'x', 5, [], { manifestJson: J(man('plugin.p')) }, { executablePath: exeA }, { manifestJson: 5, executablePath: exeA }, { manifestJson: {}, executablePath: exeA }]) {
      assert.match(await code(() => r.register(bad)), /^(REGISTER_INPUT_INVALID|EXECUTABLE_PATH_INVALID)$/);
    }
    assert.equal(r.list().length, 0);
  });
});

describe('SW-042 manifest parsing: bounded, strict, no prototype keys, no ambiguity', () => {
  it('rejects oversize, malformed encoding and malformed JSON without side effects', async () => {
    const r = reg();
    const good = J(man('plugin.m'));
    await rejects(r, { manifestJson: good + ' '.repeat(MAX_MANIFEST_BYTES), executablePath: exeA }, 'MANIFEST_TOO_LARGE');
    await rejects(r, { manifestJson: Buffer.alloc(MAX_MANIFEST_BYTES + 1, 0x20), executablePath: exeA }, 'MANIFEST_TOO_LARGE');
    await rejects(r, { manifestJson: Buffer.from([0x7b, 0xff, 0xfe, 0x7d]), executablePath: exeA }, 'MANIFEST_INVALID'); // invalid UTF-8
    await rejects(r, { manifestJson: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(good)]), executablePath: exeA }, 'MANIFEST_INVALID'); // BOM
    for (const text of ['', ' ', 'null', '[]', '"x"', '5', '{', '{"a":}', good + 'x', good + '{}', "{'a':1}", '{"a":1,}', '{"a":01}', '{"a":"\\ud800"}', '{"a":"line\nbreak"}', '\u0000' + good]) {
      assert.match(await code(() => r.register({ manifestJson: text, executablePath: exeA })), /^MANIFEST_(INVALID|UNKNOWN_FIELD)$/, JSON.stringify(text).slice(0, 40));
    }
    assert.equal(await code(() => reg({ maxManifestBytes: 100 }).register({ manifestJson: good, executablePath: exeA })), 'MANIFEST_TOO_LARGE');
    assert.equal(r.list().length, 0);
  });

  it('rejects prototype-pollution keys, duplicate keys, id mismatches and unknown fields at every level', async () => {
    const r = reg();
    const base = J(man('plugin.m'));
    for (const key of ['__proto__', 'constructor', 'prototype']) {
      await rejects(r, { manifestJson: base.replace('{"schemaVersion"', `{"${key}":{"polluted":true},"schemaVersion"`), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
      await rejects(r, { manifestJson: J(man('plugin.m', {}, { 'op.read': op('op.read', { inputSchema: JSON.parse(`{"${key}":{"x":1}}`) }) })).replace('"inputSchema":{}', '"inputSchema":{}'), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
    }
    assert.equal({}.polluted, undefined);
    await rejects(r, { manifestJson: base.replace('"id":"plugin.m"', '"id":"plugin.m","id":"plugin.other"'), executablePath: exeA }, 'MANIFEST_DUPLICATE_OPERATION');
    const dupOps = '{"schemaVersion":1,"id":"plugin.m","kind":"command","name":"n","version":"1","description":"d","state":"registered","operations":{"op.a":' + J(op('op.a')) + ',"op.a":' + J(op('op.a')) + '}}';
    await rejects(r, { manifestJson: dupOps, executablePath: exeA }, 'MANIFEST_DUPLICATE_OPERATION');
    await rejects(r, { manifestJson: J(man('plugin.m', {}, { 'op.a': op('op.b') })), executablePath: exeA }, 'MANIFEST_DUPLICATE_OPERATION'); // key and declared id differ
    await rejects(r, { manifestJson: J({ ...man('plugin.m'), enabled: true }), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
    await rejects(r, { manifestJson: J({ ...man('plugin.m'), grants: ['read'] }), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
    await rejects(r, { manifestJson: J(man('plugin.m', {}, { 'op.read': { ...op('op.read'), privileged: true } })), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
    await rejects(r, { manifestJson: J(man('plugin.m', {}, { 'op.read': op('op.read', { outputBounds: { maxOutputBytes: 10, extra: 1 } }) })), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
    await rejects(r, { manifestJson: J(man('plugin.m', { kind: 'agent', capabilities: { supportsSession: true, supportsApproval: true, supportsResume: true, supportsStreaming: true, supportsShell: true } })), executablePath: exeA }, 'MANIFEST_UNKNOWN_FIELD');
  });

  it('rejects schema, kind, identifier, effect-class and operation-policy violations, including unsafe shell settings', async () => {
    const r = reg();
    const bad = (m, expected = 'MANIFEST_INVALID') => rejects(r, { manifestJson: J(m), executablePath: exeA }, expected);
    await bad({ ...man('plugin.m'), schemaVersion: 2 });
    await bad({ ...man('plugin.m'), schemaVersion: '1' });
    await bad(man('plugin.m', { kind: 'service' }));
    await bad(man('plugin.m', { kind: 'command', capabilities: { supportsSession: false, supportsApproval: false, supportsResume: false, supportsStreaming: false } }));
    for (const id of ['', ' x', 'a b', '../x', 'a/b', 'a\\b', '.hidden', 'x'.repeat(129), 'café', 'a\u0000b']) await bad(man(id));
    await bad(man('plugin.m', {}, {}));
    await bad(man('plugin.m', {}, { 'op bad': op('op bad') }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { effectClass: 'root' }) }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { timeoutMs: 0 }) }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { timeoutMs: 86_400_001 }) }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { outputBounds: { maxOutputBytes: 50 * 1024 * 1024 + 1 } }) }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { projectCwdRequired: 'yes' }) }));
    const pol = (over) => ({ executable: 'tool-a.exe', args: [], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], ...over });
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { executablePolicy: pol({ allowShell: true }) }) }), 'MANIFEST_UNSAFE_POLICY');
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { executablePolicy: pol({ windowsHide: false }) }) }), 'MANIFEST_UNSAFE_POLICY');
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { executablePolicy: pol({ args: ['a\u0000b'] }) }) }), 'MANIFEST_UNSAFE_POLICY');
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { executablePolicy: pol({ stdio: ['pipe', 'pipe', 'pipe'] }) }) }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { executablePolicy: pol({ args: 'rm -rf' }) }) }));
    await bad(man('plugin.m', {}, Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`op.${i}`, op(`op.${i}`)]))));
    let deep = { v: 1 };
    for (let i = 0; i < 20; i += 1) deep = { n: deep };
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { inputSchema: deep }) }));
    await bad(man('plugin.m', {}, { 'op.a': op('op.a', { inputSchema: { list: Array.from({ length: 9000 }, (_, i) => i) } }) }));
  });
});

describe('SW-042 executable binding: only the trusted path counts, never a search, never a lookalike', () => {
  it('requires the per-operation declared executable to name the supplied file (exact canonical path or its bare file name)', async () => {
    const r = reg();
    const withExe = (executable) => J(man('plugin.x', {}, { 'op.a': op('op.a', { executablePolicy: { executable, args: [], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] } }) }));
    for (const executable of ['tool-b.exe', 'tool-a.exe.evil', 'tool-a', 'node', 'TOOL-A.EXE.', '.\\tool-a.exe', 'bin/tool-a.exe', exeB, exeC, 'C:tool-a.exe', '\\\\server\\share\\tool-a.exe', bin + '\\..\\bin\\tool-a.exe', 'tool-a.exe\u0000']) {
      await rejects(r, { manifestJson: withExe(executable), executablePath: exeA }, 'EXECUTABLE_POLICY_MISMATCH');
    }
    const byName = await r.register({ manifestJson: withExe('TOOL-A.EXE'), executablePath: exeA });
    assert.equal(byName.executable.canonicalPath.toLowerCase(), exeA.toLowerCase());
    const r2 = reg();
    assert.ok(await r2.register({ manifestJson: withExe(exeA), executablePath: exeA }));
    assert.ok(await reg().register({ manifestJson: withExe(exeA.toUpperCase().replace('.EXE', '.exe')), executablePath: exeA }));
    // a trailing-prefix lookalike file is a different file and is refused when it is not the declared one
    await rejects(reg(), { manifestJson: withExe('tool-a.exe'), executablePath: exeC }, 'EXECUTABLE_POLICY_MISMATCH');
  });

  it('refuses unsafe or ambiguous executable paths without any lookup: relative, missing, directory, UNC, traversal, junction', async () => {
    const r = reg();
    symlinkSync(bin, join(run, 'junction-bin'), 'junction');
    const m = J(man('plugin.x'));
    for (const p of ['tool-a.exe', '.\\tool-a.exe', 'bin\\tool-a.exe', '', undefined, null, 5, {}, join(bin, 'missing.exe'), bin, run, '\\\\server\\share\\tool-a.exe', '\\\\?\\' + exeA,
      exeA +'\\..\\tool-a.exe', exeA + '\u0000', exeA.slice(0, 2) + 'tool-a.exe', join(run, 'junction-bin', 'tool-a.exe')]) {
      const c = await code(() => r.register({ manifestJson: m, executablePath: p }));
      assert.equal(c, 'EXECUTABLE_PATH_INVALID', String(p));
    }
    assert.equal(r.list().length, 0);
    rmdirSync(join(run, 'junction-bin'));
  });

  it('too-large executables are refused by a bounded read, and the limit option cannot be raised', async () => {
    const small = reg({ maxExecutableBytes: 8 });
    assert.equal(await code(() => small.register({ manifestJson: J(man('plugin.big')), executablePath: exeA })), 'EXECUTABLE_TOO_LARGE');
    assert.equal(small.list().length, 0);
    for (const bad of [{ maxExecutableBytes: 0 }, { maxExecutableBytes: 2 ** 31 }, { maxManifestBytes: MAX_MANIFEST_BYTES + 1 }, { maxManifestBytes: 1.5 }, { maxManifestBytes: '10' }, null, 5]) {
      let c = 'NO_ERROR';
      try { reg(bad); } catch (e) { c = e instanceof CapabilityRegistryError ? e.code : 'OTHER'; }
      assert.equal(c, 'OPTIONS_INVALID', JSON.stringify(bad));
    }
  });
});

describe('SW-042 identity: manifest fingerprint, executable SHA-256, idempotence, conflicts and isolation', () => {
  it('records an independently reproducible SHA-256 of the executable and a deterministic manifest fingerprint that is a different thing', async () => {
    const r = reg();
    const m = man('plugin.fp', {}, { 'op.b': op('op.b'), 'op.a': op('op.a') });
    const rec = await r.register({ manifestJson: J(m), executablePath: exeA });
    const bytes = readFileSync(exeA);
    assert.equal(rec.executable.sha256, sha(bytes));
    assert.equal(rec.executable.sizeBytes, bytes.length);
    assert.match(rec.executable.fileId, /^\d+:\d+$/);
    assert.equal(rec.manifestFingerprint, sha(Buffer.from('my-centcom/c04/manifest-fingerprint/v1\n' + canonical(m), 'utf8')));
    assert.notEqual(rec.manifestFingerprint, rec.executable.sha256);
    assert.equal(rec.manifestFingerprint, fingerprintManifest(m));
    // key order and whitespace are irrelevant; any semantic field changes the fingerprint
    const reordered = JSON.stringify(m, null, 4).split('\n').join('\r\n');
    const rev = JSON.parse(J({ ...m, operations: { 'op.a': m.operations['op.a'], 'op.b': m.operations['op.b'] } }));
    assert.equal(fingerprintManifest(rev), rec.manifestFingerprint);
    assert.equal((await reg().register({ manifestJson: reordered, executablePath: exeA })).manifestFingerprint, rec.manifestFingerprint);
    for (const change of [{ version: '1.0.1' }, { description: 'other' }, { name: 'other' }]) assert.notEqual(fingerprintManifest({ ...m, ...change }), rec.manifestFingerprint);
    assert.notEqual(fingerprintManifest({ ...m, operations: { ...m.operations, 'op.a': op('op.a', { timeoutMs: 5001 }) } }), rec.manifestFingerprint);
  });

  it('duplicate identical registration is idempotent; a changed manifest, a different executable or a different path under a reused id fails closed', async () => {
    const r = reg();
    const m = man('plugin.dup');
    const first = await r.register({ manifestJson: J(m), executablePath: exeA });
    assert.equal(await r.register({ manifestJson: J(m), executablePath: exeA }), first);
    assert.equal(r.list().length, 1);
    assert.equal(await code(() => r.register({ manifestJson: J({ ...m, version: '2.0.0' }), executablePath: exeA })), 'PLUGIN_CONFLICT');
    assert.equal(await code(() => r.register({ manifestJson: J({ ...m, description: 'changed' }), executablePath: exeA })), 'PLUGIN_CONFLICT');
    const copy = join(bin, 'copy-of-a.exe');
    copyFileSync(exeA, copy);
    const same = J(man('plugin.dup', {}, { 'op.read': op('op.read', { executablePolicy: { executable: exeA, args: ['--flag'], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] } }) }));
    assert.equal(await code(() => r.register({ manifestJson: same, executablePath: exeA })), 'PLUGIN_CONFLICT', 'declared executable text is part of the manifest');
    const swapped = reg();
    const withB = man('plugin.swap', {}, { 'op.read': op('op.read', { executablePolicy: { executable: 'tool-b.exe', args: [], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] } }) });
    await swapped.register({ manifestJson: J(withB), executablePath: exeB });
    writeFileSync(join(bin, 'other'), 'x');
    assert.equal(r.list().length, 1);
    assert.equal(first.executable.sha256, sha(readFileSync(exeA)));
  });

  it('plugins stay isolated: shared operation ids, prefix-confusable plugin ids and cross-plugin lookups do not cross-resolve', async () => {
    const r = reg();
    await r.register({ manifestJson: J(man('plugin.a', {}, { 'op.read': op('op.read'), 'op.shared': op('op.shared') })), executablePath: exeA });
    await r.register({ manifestJson: J(man('plugin.a.b', {}, { 'op.other': op('op.other', { effectClass: 'destructive' }), 'op.shared': op('op.shared', { effectClass: 'read' }) })), executablePath: exeA });
    const ok = await r.inspectOperation('plugin.a', 'op.shared');
    assert.equal(ok.ok, true);
    assert.equal(ok.record.pluginId, 'plugin.a');
    assert.equal((await r.inspectOperation('plugin.a', 'op.other')).reason, 'UNKNOWN_OPERATION');
    assert.equal((await r.inspectOperation('plugin.a.b', 'op.read')).reason, 'UNKNOWN_OPERATION');
    assert.equal((await r.inspectOperation('plugin.a.b', 'op.other')).operation.effectClass, 'destructive');
    assert.equal((await r.inspectOperation('plugin.', 'op.read')).reason, 'UNKNOWN_PLUGIN');
    assert.equal((await r.inspectOperation('PLUGIN.A', 'op.read')).reason, 'UNKNOWN_PLUGIN');
    assert.equal((await r.inspectOperation('plugin.a', 5)).reason, 'INPUT_INVALID');
    assert.equal((await r.revalidate(5)).reason, 'INPUT_INVALID');
    assert.equal(r.list().length, 2);
  });

  it('a returned inspection is a frozen snapshot of declared facts and carries no permission to run', async () => {
    const r = reg();
    await r.register({ manifestJson: J(man('plugin.snap')), executablePath: exeA });
    const i = await r.inspectOperation('plugin.snap', 'op.read');
    assert.equal(i.ok, true);
    assert.equal(i.operation.verified, false);
    assert.equal(i.record.status.authorization, 'UNAUTHORIZED');
    assert.equal(i.record.status.selection, 'DISABLED');
    assert.deepEqual(Object.keys(i).sort(), ['ok', 'operation', 'record']);
  });
});

describe('SW-042 immutability against caller-side mutation', () => {
  it('mutating the input text, buffer, returned records or listing cannot change the catalog', async () => {
    const r = reg();
    const bytes = Buffer.from(J(man('plugin.imm')));
    const rec = await r.register({ manifestJson: bytes, executablePath: exeA });
    const fp = rec.manifestFingerprint;
    bytes.fill(0x20);
    assert.equal(r.get('plugin.imm').manifestFingerprint, fp);
    assert.throws(() => { rec.pluginId = 'plugin.evil'; }, TypeError);
    assert.throws(() => { rec.executable.sha256 = 'x'; }, TypeError);
    assert.throws(() => { rec.operations[0].effectClass = 'destructive'; }, TypeError);
    assert.throws(() => { rec.operations.push({}); }, TypeError);
    assert.throws(() => { rec.status.authorization = 'AUTHORIZED'; }, TypeError);
    assert.throws(() => { r.list().push(rec); }, TypeError);
    assert.equal(r.get('plugin.imm').operations[0].effectClass, 'read');
    const m = man('plugin.imm2');
    const text = J(m);
    m.operations['op.read'].effectClass = 'destructive';
    const rec2 = await r.register({ manifestJson: text, executablePath: exeA });
    assert.equal(rec2.operations[0].effectClass, 'read');
  });
});

describe('SW-042 static boundary: no process, worker, database, HTTP, host or authorization import; no consumer', () => {
  it('the source imports only crypto, fs, path and the shared contracts, and has no launch capability', () => {
    const src = readFileSync(SRC, 'utf8');
    const imports = [...src.matchAll(/^import[^;]*from '([^']+)';/gm)].map((m) => m[1]).sort();
    assert.deepEqual(imports, ['@my-centcom/contracts', 'node:crypto', 'node:fs', 'node:fs/promises', 'node:path']);
    assert.doesNotMatch(src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, ''), /child_process|\bspawn\(|execFile|(?<![.\w])exec\(|\bfork\(|worker_threads|node:sqlite|fastify|boundedProcessHost|pairedAuthority|durableIntentCoordinator|operationCatalog|setUid|process\.env/i);
    const dist = readFileSync(join(ROOT, 'apps', 'daemon', 'dist', 'plugins', 'registry', 'verifiedCapabilityRegistry.js'), 'utf8');
    assert.doesNotMatch(dist, /child_process|boundedProcessHost|node:sqlite/);
  });

  it('bootstrap and other owners have no runtime import of the raw registry; reviewed projection composition may name its type', () => {
    for (const f of ['bootstrap/secureMain.ts', 'bootstrap/main.ts', 'bootstrap/app.ts', 'transports/http/secureRoutes.ts', 'runs/durableIntentCoordinator.ts', 'projects/pairedAuthority.ts', 'storage/sqliteLedger.ts', 'runtime/boundedProcessHost.ts', 'plugins/registry/operationCatalog.ts']) {
      const source = readFileSync(join(ROOT, 'apps', 'daemon', 'src', ...f.split('/')), 'utf8');
      assert.doesNotMatch(source.replace(/^import type[^;]*;\r?\n/gm, ''), /verifiedCapabilityRegistry/, f);
    }
    for (const f of ['secureMain.js', 'main.js']) assert.doesNotMatch(readFileSync(join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', f), 'utf8'), /verifiedCapabilityRegistry/, f);
  });

  it('registration, listing and inspection start no process and write no file', async () => {
    const before = procWraps();
    const files = readdirSync(bin).sort().join('|');
    const r = reg();
    await r.register({ manifestJson: J(man('plugin.quiet')), executablePath: exeA });
    await r.inspectOperation('plugin.quiet', 'op.read');
    await r.revalidate('plugin.quiet', { currentManifestJson: J(man('plugin.quiet')) });
    r.list();
    assert.equal(procWraps(), before);
    assert.equal(readdirSync(bin).sort().join('|'), files);
  });
});

function canonical(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
}
