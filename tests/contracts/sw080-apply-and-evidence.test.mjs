import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { validateProposal } from '../../apps/daemon/dist/context/changeProposal.js';
import { createGitEvidence } from '../../apps/daemon/dist/context/gitEvidence.js';
import { applyProposal, recoverJournal, SimulatedCrash, __journalFileForTests } from '../../apps/daemon/dist/runs/changeApplier.js';
import { parseTapSummary, judgeTestRun, TEST_PROFILES } from '../../apps/daemon/dist/runtime/testExecution.js';
import { findGit } from '../../apps/daemon/dist/runtime/provisionedExecution.js';

/** SW-080 Phases 4 and 6: the trusted applier (journal, verified rollback, crash recovery) and independent Git evidence, on disposable repositories with the real Git. No model. */
const BASE = path.resolve('.switchyard-dev/cache/sw080/apply');
const GIT = findGit();
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const g = (cwd, ...a) => execFileSync(GIT, ['-c', 'core.autocrlf=false', ...a], { cwd, windowsHide: true, shell: false, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: 'NUL', GIT_CONFIG_NOSYSTEM: '1' } }).trim();
const EV = createGitEvidence({ gitExecutablePath: GIT });
let n = 0;

before(() => fs.mkdirSync(BASE, { recursive: true }));
after(() => { try { fs.rmSync(BASE, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 }); } catch { /* retained */ } });

/** A disposable source repository + a run workspace cloned from it, a proposal validated against the workspace, and a private journal directory. */
function scene() {
  const d = path.join(BASE, 's' + (n += 1) + '-' + crypto.randomBytes(3).toString('hex')); fs.mkdirSync(path.join(d, 'src'), { recursive: true }); fs.mkdirSync(path.join(d, 'tests'), { recursive: true });
  const src = path.join(d, 'origin'); fs.mkdirSync(path.join(src, 'src'), { recursive: true }); fs.mkdirSync(path.join(src, 'tests'));
  fs.writeFileSync(path.join(src, 'src', 'calc.js'), 'export const add = (a, b) => a - b;\r\n'); // CRLF on purpose: bytes must survive the clone
  fs.writeFileSync(path.join(src, 'src', 'old.js'), 'export const old = 1;\n'); fs.writeFileSync(path.join(src, 'src', 'keep.js'), 'export const keep = 1;\n');
  fs.writeFileSync(path.join(src, 'tests', 'calc.test.js'), 'x\n'); fs.writeFileSync(path.join(src, 'README.md'), '# demo\n');
  g(src, 'init', '-q'); g(src, 'add', '-A'); g(src, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'init');
  const ws = path.join(d, 'ws'); const c = EV.createWorkspace(src, ws); assert.equal(c.ok, true, JSON.stringify(c));
  const root = fs.realpathSync.native(ws); const journal = path.join(d, 'journal');
  const pre = (p) => sha(fs.readFileSync(path.join(root, p)));
  const ops = [
    { op: 'modify', path: 'src/calc.js', preimageSha256: pre('src/calc.js'), content: 'export const add = (a, b) => a + b;\r\n' },
    { op: 'create', path: 'src/mul.js', content: 'export const mul = (a, b) => a * b;\n' },
    { op: 'delete', path: 'src/old.js', preimageSha256: pre('src/old.js') },
    { op: 'rename', path: 'README.md', to: 'docs.md', preimageSha256: pre('README.md') },
  ];
  const v = validateProposal({ summary: 'fix add and tidy', operations: ops }, { root }); assert.equal(v.ok, true, JSON.stringify(v));
  return { d, src, root, journal, head: c.head, v, ops, apply: (faults) => applyProposal({ workspaceRoot: root, journalDir: journal, proposalId: 'prop.TEST', proposalDigest: v.digest, proposal: v.proposal, faults }) };
}
const cleanAndOriginal = (s) => { assert.equal(g(s.root, 'status', '--porcelain'), '', 'workspace clean'); assert.equal(g(s.root, 'rev-parse', 'HEAD'), s.head); assert.equal(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), 'export const add = (a, b) => a - b;\r\n'); };

describe('SW-080 run workspace', () => {
  it('is a byte-exact local clone at the same HEAD with no way back to the source; a dirty source is refused', () => {
    const s = scene();
    assert.equal(g(s.root, 'remote'), ''); assert.equal(EV.headOf(s.root), s.head);
    assert.equal(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), 'export const add = (a, b) => a - b;\r\n', 'CRLF bytes preserved (no autocrlf)');
    fs.writeFileSync(path.join(s.src, 'dirty.js'), 'x'); assert.equal(EV.createWorkspace(s.src, path.join(s.d, 'ws2')).code, 'DIRTY');
    fs.rmSync(path.join(s.src, 'dirty.js')); assert.equal(EV.createWorkspace(s.src, s.root).code, 'WORKSPACE_EXISTS');
    assert.equal(EV.createWorkspace(path.join(s.d, 'nope'), path.join(s.d, 'ws3')).code, 'ROOT_INVALID');
  });
});

describe('SW-080 trusted apply + independent Git evidence', () => {
  it('applies modify, create, delete and rename; every byte is verified; Git evidence equals the approved proposal; the source repository is untouched', () => {
    const s = scene(); const r = s.apply(); assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.state, 'APPLIED');
    assert.equal(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), 'export const add = (a, b) => a + b;\r\n');
    assert.equal(fs.existsSync(path.join(s.root, 'src/old.js')), false); assert.equal(fs.existsSync(path.join(s.root, 'README.md')), false); assert.equal(fs.readFileSync(path.join(s.root, 'docs.md'), 'utf8'), '# demo\n');
    const e = EV.observe(s.root, s.head, s.v.proposal); assert.equal(e.ok, true); const ev = e.evidence;
    assert.deepEqual({ match: ev.match, headUnchanged: ev.headUnchanged, un: ev.unexpected, ms: ev.missing, mm: ev.mismatched, ur: ev.unreadable }, { match: true, headUnchanged: true, un: [], ms: [], mm: [], ur: [] });
    assert.deepEqual(ev.changes.map((c) => c.path), ['README.md', 'docs.md', 'src/calc.js', 'src/mul.js', 'src/old.js']);
    assert.match(ev.treeSha256, /^[a-f0-9]{64}$/); assert.match(ev.diffSha256, /^[a-f0-9]{64}$/);
    assert.equal(EV.observe(s.root, s.head, s.v.proposal).evidence.treeSha256, ev.treeSha256, 'the evidence digest is stable for identical bytes');
    assert.equal(g(s.src, 'status', '--porcelain'), '', 'the source repository was never touched'); assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(s.journal), 'utf8')).state, 'APPLIED');
  });

  it('Git evidence does not believe the proposal: an extra file, a different content or a changed HEAD is reported, not tolerated', () => {
    const s = scene(); s.apply();
    fs.writeFileSync(path.join(s.root, 'src/extra.js'), 'surprise\n');
    let ev = EV.observe(s.root, s.head, s.v.proposal).evidence; assert.equal(ev.match, false); assert.deepEqual(ev.unexpected, ['src/extra.js']);
    fs.rmSync(path.join(s.root, 'src/extra.js'));
    fs.writeFileSync(path.join(s.root, 'src/mul.js'), 'export const mul = () => 0;\n');
    ev = EV.observe(s.root, s.head, s.v.proposal).evidence; assert.equal(ev.match, false); assert.deepEqual(ev.mismatched, ['src/mul.js']);
    fs.writeFileSync(path.join(s.root, 'src/mul.js'), s.ops[1].content); assert.equal(EV.observe(s.root, s.head, s.v.proposal).evidence.match, true);
    fs.rmSync(path.join(s.root, 'src/mul.js')); ev = EV.observe(s.root, s.head, s.v.proposal).evidence; assert.ok(ev.missing.includes('src/mul.js')); assert.equal(ev.match, false);
    g(s.root, 'add', '-A'); g(s.root, '-c', 'user.name=t', '-c', 'user.email=t@e.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'sneaky');
    assert.equal(EV.observe(s.root, s.head, s.v.proposal).evidence.headUnchanged, false);
  });

  it('a failing operation rolls everything back, proves the restoration, and leaves the workspace byte-identical', () => {
    const s = scene(); const r = s.apply({ failWith: (stage, i) => (stage === 'OP' && i === 2 ? 'disk full' : undefined) });
    assert.deepEqual({ ok: r.ok, code: r.code, state: r.state, un: r.unrestored }, { ok: false, code: 'APPLY_FAILED', state: 'ROLLED_BACK', un: [] }); cleanAndOriginal(s);
    assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(s.journal), 'utf8')).state, 'ROLLED_BACK');
    assert.equal(s.apply().code, 'JOURNAL_EXISTS', 'a proposal is never silently re-applied once a journal exists');
  });

  it('a crash mid-apply (process death) leaves an APPLYING journal; recovery rolls back, never re-applies, and reports the outcome', () => {
    const s = scene();
    assert.throws(() => s.apply({ before: (stage, i) => { if (stage === 'AFTER_OP' && i === 1) throw new SimulatedCrash('after op 1'); } }), SimulatedCrash);
    assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(s.journal), 'utf8')).state, 'APPLYING');
    assert.equal(g(s.root, 'status', '--porcelain') !== '', true, 'the crash left partial changes');
    const rec = recoverJournal({ workspaceRoot: s.root, journalDir: s.journal });
    assert.deepEqual({ found: rec.found, prior: rec.priorState, state: rec.state, un: rec.unrestored }, { found: true, prior: 'APPLYING', state: 'ROLLED_BACK', un: [] }); cleanAndOriginal(s);
    assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }).state, 'ROLLED_BACK', 'recovery is idempotent');
    assert.equal(s.apply().code, 'JOURNAL_EXISTS');
    assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: path.join(s.d, 'no-journal') }).found, false);
  });

  it('a crash in the middle of an operation (started, not done) is covered by rollback', () => {
    const s = scene();
    assert.throws(() => s.apply({ before: (stage, i) => { if (stage === 'AFTER_START' && i === 2) throw new SimulatedCrash('between start and delete'); } }), SimulatedCrash);
    const rec = recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }); assert.equal(rec.state, 'ROLLED_BACK'); cleanAndOriginal(s);
  });

  it('a stale preimage stops the apply BEFORE any mutation', () => {
    const s = scene(); fs.writeFileSync(path.join(s.root, 'src/calc.js'), 'changed by someone else\n');
    const r = s.apply(); assert.deepEqual({ ok: r.ok, code: r.code, state: r.state }, { ok: false, code: 'PREIMAGE_CHANGED', state: 'NOT_STARTED' });
    assert.equal(fs.existsSync(path.join(s.root, 'src/mul.js')), false); assert.equal(fs.readFileSync(path.join(s.root, 'src/old.js'), 'utf8'), 'export const old = 1;\n');
  });

  it('a create target that appears, or a rename target that exists, stops the apply before any mutation', () => {
    const s = scene(); fs.writeFileSync(path.join(s.root, 'src/mul.js'), 'squatter\n');
    assert.equal(s.apply().code, 'TARGET_NOT_FREE'); assert.equal(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), 'export const add = (a, b) => a - b;\r\n');
    const t = scene(); fs.writeFileSync(path.join(t.root, 'docs.md'), 'squatter\n'); assert.equal(t.apply().code, 'TARGET_NOT_FREE');
  });

  it('a concurrent third-party change during the apply is detected: rollback restores what it can and REPORTS what it cannot guarantee', () => {
    const s = scene();
    const r = s.apply({ before: (stage, i) => { if (stage === 'AFTER_OP' && i === 0) fs.writeFileSync(path.join(s.root, 'src/calc.js'), 'third party edit after our write\n'); }, failWith: (stage, i) => (stage === 'OP' && i === 3 ? 'later failure' : undefined) });
    assert.equal(r.ok, false); assert.equal(r.state, 'ROLLBACK_INCOMPLETE'); assert.deepEqual(r.unrestored, ['src/calc.js']);
    assert.equal(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), 'third party edit after our write\n', 'a file someone else changed is never overwritten by a rollback');
    assert.equal(fs.existsSync(path.join(s.root, 'src/mul.js')), false, 'what could be restored was restored'); assert.equal(fs.readFileSync(path.join(s.root, 'src/old.js'), 'utf8'), 'export const old = 1;\n');
    assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(s.journal), 'utf8')).state, 'ROLLBACK_INCOMPLETE');
  });

  it('a tampered backup is never trusted: rollback reports ROLLBACK_INCOMPLETE instead of writing unverified bytes', () => {
    const s = scene();
    // canonical order is by path: 0 README.md (rename), 1 src/calc.js (modify), 2 src/mul.js (create), 3 src/old.js (delete)
    assert.throws(() => s.apply({ before: (stage, i) => { if (stage === 'AFTER_OP' && i === 1) throw new SimulatedCrash('x'); } }), SimulatedCrash);
    fs.writeFileSync(path.join(s.journal, 'b1.bin'), 'forged backup');
    const rec = recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }); assert.equal(rec.state, 'ROLLBACK_INCOMPLETE'); assert.deepEqual(rec.unrestored, ['src/calc.js']);
    assert.notEqual(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), 'forged backup');
  });

  it('the commit stages ONLY the approved paths: a stray file is left out, the parent is the base HEAD and the files equal the proposal', () => {
    const s = scene(); s.apply(); fs.writeFileSync(path.join(s.root, 'stray.txt'), 'not approved\n');
    const paths = [...new Set(s.v.effect.paths)];
    const c = EV.commit({ root: s.root, baseHead: s.head, paths, message: 'sw-080: fix add\n\nproposal prop.TEST' });
    assert.equal(c.ok, true, JSON.stringify(c)); assert.equal(c.parent, s.head); assert.deepEqual(c.files, ['README.md', 'docs.md', 'src/calc.js', 'src/mul.js', 'src/old.js']);
    assert.match(g(s.root, 'status', '--porcelain'), /\?\? stray\.txt/); assert.equal(g(s.root, 'log', '-1', '--format=%an'), 'my-centcom');
    assert.equal(EV.commit({ root: s.root, baseHead: s.head, paths, message: 'again' }).code, 'HEAD_CHANGED', 'a second commit against the old base is refused');
    assert.equal(g(s.src, 'rev-parse', 'HEAD'), s.head, 'the source repository HEAD never moved');
  });

  it('commit refuses hostile path lists and a moved HEAD', () => {
    const s = scene(); s.apply();
    for (const bad of [[], ['--all'], ['../x'], ['a\\b'], ['x\u0000y']]) assert.equal(EV.commit({ root: s.root, baseHead: s.head, paths: bad, message: 'm' }).ok, false, JSON.stringify(bad));
    assert.equal(EV.commit({ root: s.root, baseHead: 'f'.repeat(40), paths: ['src/mul.js'], message: 'm' }).code, 'HEAD_CHANGED');
  });
});

describe('SW-101-R2 atomic journal durability', () => {
  for (const stage of ['OPEN', 'WRITE', 'FLUSH', 'CLOSE', 'REPLACE']) it(`failed journal ${stage} after mutation rolls back, preserves errno and never reports apply success`, () => {
    const s = scene(); let write = 0;
    const r = s.apply({ before: (at) => {
      if (at === 'JOURNAL_OPEN') write++;
      if (write === 4 && at === 'JOURNAL_' + stage) throw Object.assign(new Error('injected I/O failure'), { code: 'EIO', syscall: stage.toLowerCase() });
    } });
    assert.equal(r.ok, false); assert.equal(r.state, 'ROLLED_BACK');
    assert.equal(r.ioFailure.stage, stage); assert.equal(r.ioFailure.code, 'EIO');
    assert.match(r.ioFailure.targetSha256, /^[a-f0-9]{64}$/);
    assert.equal(JSON.stringify(r.ioFailure).includes(s.d), false, 'no raw private path in evidence');
    cleanAndOriginal(s); assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }).state, 'ROLLED_BACK');
    assert.equal(s.apply().code, 'JOURNAL_EXISTS');
  });

  it('exclusive temp creation never overwrites or removes an unexpected existing temp', () => {
    const s = scene(); let temp;
    assert.throws(() => s.apply({ before: (at, _i, ctx) => {
      if (at === 'JOURNAL_OPEN') { temp = ctx.tempFile; fs.writeFileSync(temp, 'owned by another writer', { flag: 'wx' }); }
    } }), /ATOMIC_OPEN_EEXIST/);
    assert.equal(fs.readFileSync(temp, 'utf8'), 'owned by another writer'); cleanAndOriginal(s);
    assert.equal(s.apply().code, 'JOURNAL_EXISTS');
    assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }).state, 'ROLLBACK_INCOMPLETE');
  });

  it('a flushed but not replaced initial journal remains unresolved after restart, never guessed APPLIED', () => {
    const s = scene();
    assert.throws(() => s.apply({ before: at => { if (at === 'JOURNAL_REPLACE') throw new SimulatedCrash('before first replacement'); } }), SimulatedCrash);
    cleanAndOriginal(s); assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }).state, 'ROLLBACK_INCOMPLETE');
    assert.equal(s.apply().code, 'JOURNAL_EXISTS');
  });

  it('a failed rollback journal persistence is explicitly unresolved even when source bytes were restored', () => {
    const s = scene(); let rollback = false;
    const r = s.apply({ before: at => {
      if (at === 'AFTER_OP') { rollback = true; throw new Error('controlled operation failure'); }
      if (rollback && at === 'JOURNAL_REPLACE') throw Object.assign(new Error('persistent denial'), { code: 'EIO', syscall: 'rename' });
    } });
    assert.equal(r.ok, false); assert.equal(r.state, 'ROLLBACK_INCOMPLETE');
    assert.ok(r.unrestored.includes('journal durability unverified')); assert.equal(r.rollbackIoFailure.stage, 'REPLACE');
    cleanAndOriginal(s); assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(s.journal), 'utf8')).state, 'APPLYING');
    assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }).state, 'ROLLED_BACK');
    assert.equal(s.apply().code, 'JOURNAL_EXISTS');
  });

  // A real Windows FileStream permits read/write but denies delete sharing.
  // The holder releases only after a replacement attempt has actually failed.
  for (const permanent of [false, true]) it(`real Windows journal handle ${permanent ? 'persistent denial stays unresolved' : 'transient denial preserves the atomic target and completes'}`, async () => {
    const s = scene(), ready = path.join(s.d, 'holder-ready'), release = path.join(s.d, 'holder-release');
    let child, attempts = 0, armed = false;
    const script = `$h=[IO.File]::Open($env:JOURNAL,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite);try{[IO.File]::WriteAllText($env:READY,'held');$end=[DateTime]::UtcNow.AddSeconds(15);while(-not [IO.File]::Exists($env:RELEASE) -and [DateTime]::UtcNow -lt $end){[Threading.Thread]::Sleep(2)}}finally{$h.Dispose()}`;
    try {
      const r = s.apply({ before: at => {
        if (at === 'AFTER_START' && !armed) {
          armed = true;
          child = spawn(path.join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, shell: false, stdio: 'ignore', env: { ...process.env, JOURNAL: __journalFileForTests(s.journal), READY: ready, RELEASE: release } });
          const end = Date.now() + 10000;
          while (!fs.existsSync(ready) && Date.now() < end) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
          assert.equal(fs.existsSync(ready), true, 'native holder acquired the journal');
        }
        if (armed && at === 'JOURNAL_REPLACE') { attempts++; if (!permanent && attempts === 2) fs.writeFileSync(release, 'release'); }
      } });
      assert.ok(attempts >= 2, 'real denied replacement was retried, not a solitary uncontended success');
      if (permanent) {
        assert.equal(r.ok, false); assert.equal(r.ioFailure.syscall, 'rename'); assert.equal(r.ioFailure.code, 'EPERM');
        assert.equal(r.state, 'ROLLBACK_INCOMPLETE'); cleanAndOriginal(s);
      } else { assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(s.journal), 'utf8')).state, 'APPLIED'); }
    } finally { fs.writeFileSync(release, 'release'); if (child && child.exitCode === null) await new Promise(resolve => child.once('exit', resolve)); }
    if (permanent) assert.equal(recoverJournal({ workspaceRoot: s.root, journalDir: s.journal }).state, 'ROLLED_BACK');
  });

  it('two real processes cannot overwrite the same create-only journal reservation', async () => {
    const s = scene(), journal = path.join(s.d, 'contended-journal'), barrier = path.join(s.d, 'go');
    const normalized = validateProposal({ summary: 'one create', operations: [{ op: 'create', path: 'unique.js', content: 'only once\n' }] }, { root: s.root });
    assert.equal(normalized.ok, true); const request = path.join(s.d, 'request.json');
    fs.writeFileSync(request, JSON.stringify({ workspaceRoot: s.root, journalDir: journal, proposalId: 'prop.CONCURRENT', proposalDigest: normalized.digest, proposal: normalized.proposal }));
    const moduleUrl = pathToFileURL(path.resolve('apps/daemon/dist/runs/changeApplier.js')).href;
    const source = `import fs from 'node:fs';import{applyProposal}from ${JSON.stringify(moduleUrl)};const[i,ready,go,out]=process.argv.slice(1);fs.writeFileSync(ready,'ready');const end=Date.now()+10000;while(!fs.existsSync(go)&&Date.now()<end)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,2);const r=applyProposal(JSON.parse(fs.readFileSync(i)));fs.writeFileSync(out,JSON.stringify(r));`;
    const jobs = ['a', 'b'].map(id => {
      const ready = path.join(s.d, id + '.ready'), out = path.join(s.d, id + '.json');
      const p = spawn(process.execPath, ['--input-type=module', '-e', source, request, ready, barrier, out], { windowsHide: true, shell: false, stdio: 'ignore' });
      return { ready, out, done: new Promise(resolve => p.once('exit', resolve)) };
    });
    const end = Date.now() + 10000;
    while (!jobs.every(j => fs.existsSync(j.ready)) && Date.now() < end) await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(jobs.every(j => fs.existsSync(j.ready)), true); fs.writeFileSync(barrier, 'go');
    assert.deepEqual(await Promise.all(jobs.map(j => j.done)), [0, 0]);
    const results = jobs.map(j => JSON.parse(fs.readFileSync(j.out)));
    assert.equal(results.filter(r => r.ok).length, 1); assert.equal(results.find(r => !r.ok).code, 'JOURNAL_EXISTS');
    assert.equal(fs.readFileSync(path.join(s.root, 'unique.js'), 'utf8'), 'only once\n');
    assert.equal(JSON.parse(fs.readFileSync(__journalFileForTests(journal), 'utf8')).state, 'APPLIED');
  });
});

describe('SW-080 test verdict rule (a zero exit code is not a pass)', () => {
  const TAP = (t, p, f, c = 0, s = 0, td = 0) => `TAP version 13\n# tests ${t}\n# suites 0\n# pass ${p}\n# fail ${f}\n# cancelled ${c}\n# skipped ${s}\n# todo ${td}\n# duration_ms 1\n`;
  const J = (over) => judgeTestRun({ outcome: 'EXITED', exitCode: 0, summary: parseTapSummary(TAP(4, 4, 0)), expectedMinTests: 4, ...over });
  it('parses the TAP summary and passes only when every count agrees', () => {
    assert.deepEqual(parseTapSummary(TAP(4, 4, 0)), { tests: 4, pass: 4, fail: 0, cancelled: 0, skipped: 0, todo: 0 }); assert.equal(J().passed, true);
  });
  it('fails for each way a green exit code can lie', () => {
    assert.deepEqual(J({ summary: parseTapSummary(TAP(4, 3, 1)), exitCode: 0 }).reasons.sort(), ['ASSERTIONS_FAILED', 'NOT_ALL_PASSED']);
    assert.deepEqual(J({ summary: parseTapSummary(TAP(0, 0, 0)) }).reasons.includes('TOO_FEW_TESTS'), true);
    assert.equal(J({ summary: parseTapSummary(TAP(2, 2, 0)) }).reasons.includes('TOO_FEW_TESTS'), true, 'fewer tests than the independent minimum (a test file that was deleted or emptied)');
    assert.equal(J({ summary: null }).reasons.includes('NO_TEST_SUMMARY'), true);
    assert.equal(J({ summary: parseTapSummary(TAP(4, 3, 0, 0, 1)) }).reasons.includes('TESTS_SKIPPED'), true);
    assert.equal(J({ summary: parseTapSummary(TAP(4, 3, 0, 1)) }).reasons.includes('TESTS_CANCELLED'), true);
    assert.equal(J({ summary: parseTapSummary(TAP(4, 3, 0, 0, 0, 1)) }).reasons.includes('TESTS_TODO'), true);
    assert.equal(J({ exitCode: 1 }).passed, false); assert.equal(J({ outcome: 'TIMEOUT', exitCode: null }).reasons.includes('PROCESS_TIMEOUT'), true);
    assert.equal(parseTapSummary('# tests 4\n# fail 0\n'), null, 'a summary without a pass count is no summary');
    assert.equal(parseTapSummary('everything is fine, trust me'), null);
  });
  it('the only profile is a fixed template: no caller-supplied argument exists', () => {
    assert.deepEqual(Object.keys(TEST_PROFILES), ['node-test-v1']);
    assert.deepEqual([...TEST_PROFILES['node-test-v1'].args], ['--preserve-symlinks', '--preserve-symlinks-main', '--test', '--test-isolation=none', '--test-reporter=tap']); assert.equal(Object.isFrozen(TEST_PROFILES), true);
  });
});
