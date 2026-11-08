import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { REVIEWED_AGENT_BUILDS, StagingError, stageAgentBuild, verifyTree, stagedDirOf } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { REVIEWED_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';

/**
 * SW-067 trusted agent staging: no process is started and no model is involved. Synthetic builds exercise every tamper class; the REAL reviewed Codex build is
 * only read (and only if it has been staged), never changed.
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw067', 'unit');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

function synthetic() {
  const dir = path.join(SCRATCH, 's-' + crypto.randomBytes(4).toString('hex'));
  const files = { 'bin/agent.exe': 'ENTRY-BYTES', 'bin/helper.exe': 'HELPER-BYTES', 'res/data.json': '{"v":1}' };
  for (const [rel, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, ...rel.split('/'))), { recursive: true }); fs.writeFileSync(path.join(dir, ...rel.split('/')), body); }
  const build = { id: 'synthetic', version: '0', npmPackage: 'x', npmIntegrity: 'x', entrypoint: 'bin/agent.exe', files: Object.entries(files).map(([rel, body]) => ({ rel, bytes: Buffer.byteLength(body), sha256: sha(body) })) };
  return { dir, build };
}

describe('SW-067 reviewed agent build: whole-tree verification', () => {
  it('an exact tree passes; a changed byte, a same-size change, a missing file, an extra file are each refused with a fixed code', () => {
    const { dir, build } = synthetic();
    assert.deepEqual(verifyTree(dir, build), { ok: true });
    fs.writeFileSync(path.join(dir, 'bin', 'helper.exe'), 'HELPER-BYTEX'); // same size, different content
    assert.deepEqual(verifyTree(dir, build), { ok: false, code: 'STAGED_TREE_MODIFIED', detail: 'bin/helper.exe' });
    fs.writeFileSync(path.join(dir, 'bin', 'helper.exe'), 'HELPER-BYTES');
    fs.writeFileSync(path.join(dir, 'res', 'data.json'), '{"v":12}'); // different size
    assert.equal(verifyTree(dir, build).ok, false);
    fs.writeFileSync(path.join(dir, 'res', 'data.json'), '{"v":1}');
    fs.writeFileSync(path.join(dir, 'res', 'extra.dll'), 'x'); // an extra file a launcher could load
    assert.deepEqual(verifyTree(dir, build), { ok: false, code: 'STAGED_TREE_MODIFIED', detail: 'extra:res/extra.dll' });
    assert.equal(verifyTree(dir, build, { exact: false }).ok, true, 'extra files are only tolerated when explicitly not exact (source trees)');
    fs.rmSync(path.join(dir, 'res', 'extra.dll'));
    fs.rmSync(path.join(dir, 'bin', 'helper.exe'));
    assert.equal(verifyTree(dir, build).ok, false);
    assert.equal(verifyTree(path.join(dir, 'nope'), build).code, 'STAGED_TREE_MISSING');
  });
  it('the launch-time check can skip hashing the entrypoint (the registry re-hashes it) but still catches a replaced sibling or a size change of the entrypoint', () => {
    const { dir, build } = synthetic();
    fs.writeFileSync(path.join(dir, 'bin', 'agent.exe'), 'ENTRY-BYTEX');
    assert.equal(verifyTree(dir, build, { hashEntrypoint: false }).ok, true, 'same-size entrypoint change is the registry\'s to catch');
    assert.equal(verifyTree(dir, build).ok, false);
    fs.writeFileSync(path.join(dir, 'bin', 'agent.exe'), 'ENTRY');
    assert.equal(verifyTree(dir, build, { hashEntrypoint: false }).ok, false, 'a size change is caught without hashing');
    fs.writeFileSync(path.join(dir, 'bin', 'agent.exe'), 'ENTRY-BYTES');
    fs.writeFileSync(path.join(dir, 'bin', 'helper.exe'), 'HELPER-EVIL!');
    assert.equal(verifyTree(dir, build, { hashEntrypoint: false }).ok, false, 'a replaced sibling is always caught');
  });
  it('a symbolic link in place of a reviewed file is refused (junction/symlink swaps)', (t) => {
    const { dir, build } = synthetic();
    const target = path.join(dir, 'bin', 'agent.exe'); fs.renameSync(target, target + '.real');
    try { fs.symlinkSync(target + '.real', target); } catch { return t.skip('symlink creation not permitted here'); }
    assert.equal(verifyTree(dir, build).ok, false);
  });
});

describe('SW-067 staging policy', () => {
  it('only reviewed builds can be staged: an unknown id, a source that is a different vendor version, or an unreadable source are refused before anything is copied', () => {
    const root = path.join(SCRATCH, 'stage-' + crypto.randomBytes(4).toString('hex'));
    assert.throws(() => stageAgentBuild({ sourceDir: SCRATCH, stagingRoot: root, buildId: 'codex-9.9.9' }), (e) => e instanceof StagingError && e.code === 'BUILD_UNKNOWN');
    fs.mkdirSync(path.join(SCRATCH, 'fake-src'), { recursive: true });
    assert.throws(() => stageAgentBuild({ sourceDir: path.join(SCRATCH, 'fake-src'), stagingRoot: root, buildId: 'codex-0.167.0-win32-x64' }), (e) => e instanceof StagingError && e.code === 'STAGE_SOURCE_NOT_REVIEWED');
    assert.equal(fs.existsSync(root), false, 'nothing was created');
  });
  it('the reviewed Codex entry pins the official package, 6 files, a Windows executable entrypoint and no voice runtime', () => {
    const b = REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64'];
    assert.equal(b.npmPackage, '@openai/codex@0.167.0-win32-x64'); assert.match(b.npmIntegrity, /^sha512-[A-Za-z0-9+/=]{86,}$/);
    assert.equal(b.files.length, 6); assert.equal(b.entrypoint, 'bin/codex.exe');
    assert.ok(b.files.every((f) => /^[a-f0-9]{64}$/.test(f.sha256) && f.bytes > 0 && !f.rel.includes('voice')));
    assert.equal(Object.isFrozen(REVIEWED_AGENT_BUILDS), true);
    assert.equal(REVIEWED_PROFILES['codex-exec-readonly-stdin'].stagedBuild, b.id, 'the production profile REQUIRES the staged reviewed build');
  });
  it('if this machine has the build staged, it is intact and staging again only verifies (never rewrites)', (t) => {
    const b = REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64'];
    const dir = stagedDirOf(path.join(ROOT, '.switchyard-data', 'agents'), b.id);
    if (!fs.existsSync(dir)) return t.skip('not staged on this machine (npm run centcom -- stage-codex)');
    const before = fs.statSync(path.join(dir, 'bin', 'codex.exe')).mtimeMs;
    const r = stageAgentBuild({ sourceDir: path.join(SCRATCH, 'absent'), stagingRoot: path.join(ROOT, '.switchyard-data', 'agents'), buildId: b.id });
    assert.equal(r.reused, true); assert.equal(fs.statSync(path.join(dir, 'bin', 'codex.exe')).mtimeMs, before);
  });
});
