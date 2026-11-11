import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve, dirname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';

/**
 * SW-041 B03-A process probe: real child processes of the benign task-owned fixture, run only through the host.
 * Measures what actually happens for timeout, cancellation, output floods, the cancel/exit race and the owned
 * sibling-write CONTROL. The control demonstrates that an unsandboxed child can write outside its cwd; it is
 * evidence of why real mutating CLI execution stays gated, and a synthetic fixture result is never evidence
 * about arbitrary agent process trees or about operating-system write confinement.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw044');
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'b03ProcessFixture.mjs');
const EXE = realpathSync.native(process.execPath);
const EXE_SHA = createHash('sha256').update(readFileSync(EXE)).digest('hex'); // trusted digest of the pinned Node binary

let run, repo, tmp, sibling;
const hosts = [];
const uid = () => 'run.' + randomBytes(16).toString('hex');
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;
const env = () => ({ SystemRoot: process.env.SystemRoot, TEMP: tmp, TMP: tmp });
const mk = (limits) => { const h = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, limits }); hosts.push(h); return h; };
const req = (args, over = {}) => ({ runId: uid(), executablePath: EXE, args: [FIXTURE, ...args], cwd: repo, environment: env(), ...over });
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
const pidOf = (r) => { const m = /PID (\d+)/.exec(r.stdoutUtf8); return m ? Number(m[1]) : undefined; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fixtureProcessCount = () => {
  const out = execFileSync(join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-Command', "@(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*b03ProcessFixture.mjs*' -and $_.Name -eq 'node.exe' }).Count"],
    { windowsHide: true, shell: false, encoding: 'utf8', timeout: 30000 });
  return Number(out.trim());
};

before(() => {
  const inside = (p, d) => p.toLowerCase().startsWith((d + sep).toLowerCase()) || p.toLowerCase() === d.toLowerCase();
  assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} (got ${os.tmpdir()})`);
  assert.ok(existsSync(join(SCRATCH, '.sw044-owner')), 'task-owned SW-044 scratch root must exist');
  run = join(SCRATCH, 'pv-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw044-owner'), 'owned by b03-process-host.probe.mjs\n', { flag: 'wx' });
  repo = join(run, 'repo');
  tmp = join(run, 'tmp');
  sibling = join(run, 'sibling');
  for (const d of [repo, tmp, sibling]) mkdirSync(d);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
  assert.equal(fixtureProcessCount(), 0, 'no fixture process exists before the probe');
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  if (run && existsSync(join(run, '.sw044-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-041 real fixture processes through the bounded host (BENIGN FIXTURE ONLY; no agent, no model)', () => {
  it('TIMEOUT: a sleeping child is stopped at the deadline, classified TIMEOUT, and the direct child is gone', async (t) => {
    const r = await mk({ timeoutMs: 600 }).run(req(['sleep', '20000']));
    assert.equal(r.outcome, 'TIMEOUT');
    assert.ok(r.durationMs >= 500 && r.durationMs < 10000, 'duration ' + r.durationMs);
    assert.notEqual(r.exitCode === 0 && r.signal === null, true);
    const pid = pidOf(r);
    assert.ok(pid, 'the fixture reported its pid before sleeping');
    assert.equal(alive(pid), false, 'direct child was reaped');
    assert.equal(r.processTreeTerminated, null, 'descendants are not observed, so no tree claim is made');
    t.diagnostic(`windows kill observation: exitCode=${r.exitCode} signal=${r.signal}`);
  });

  it('CANCEL: the matching run id is cancelled and reaped; a wrong id first changes nothing', async () => {
    const host = mk();
    const id = uid();
    const pending = host.run(req(['sleep', '20000'], { runId: id }));
    await sleep(1500);
    assert.equal(await host.cancel(uid()), false);
    assert.equal(await host.cancel(id + 'x'), false);
    assert.equal(await host.cancel(id), true);
    const r = await pending;
    assert.equal(r.outcome, 'CANCELLED');
    const pid = pidOf(r);
    assert.ok(pid);
    assert.equal(alive(pid), false);
    assert.equal(await host.cancel(id), false);
  });

  it('OUTPUT CAP: a stdout flood is cut at the byte budget on a character boundary, the child is stopped, stderr is untouched', async () => {
    const host = mk({ maxStdoutBytes: 1003 });
    const r = await host.run(req(['flood', 'stdout']));
    assert.equal(r.outcome, 'OUTPUT_LIMIT_EXCEEDED');
    assert.equal(r.stdoutTruncated, true);
    assert.equal(r.stderrTruncated, false);
    assert.ok(!r.stdoutUtf8.includes('�'));
    const bytes = Buffer.byteLength(r.stdoutUtf8, 'utf8');
    assert.ok(bytes <= 1003 && bytes >= 999, 'kept ' + bytes + ' bytes (1003 would split a character; the partial tail is dropped)');
    assert.ok(r.durationMs < 10000);
    const e = await mk({ maxStderrBytes: 2001 }).run(req(['flood', 'stderr']));
    assert.equal(e.outcome, 'OUTPUT_LIMIT_EXCEEDED');
    assert.equal(e.stderrTruncated, true);
    assert.equal(e.stdoutTruncated, false);
    assert.ok(!e.stderrUtf8.includes('�'));
  });

  it('CANCEL/EXIT RACE: cancelling at the moment a child exits is always classified truthfully and never leaks a process', async (t) => {
    const tally = { EXITED: 0, CANCELLED: 0, cancelTrue: 0, cancelFalse: 0 };
    // Every run now includes the pre-launch content hash, so calibrate the whole-run cost with a trivial run.
    const base = (await mk().run(req(['echo', '0', 'plain']))).durationMs;
    for (let i = 0; i < 12; i += 1) {
      const host = mk();
      const id = uid();
      const pending = host.run(req(['sleep', '400'], { runId: id }));
      await sleep(base + 380 + i * 14); // straddles the child's own exit (400 ms after it starts, after hash and spawn latency)
      const cancelled = await host.cancel(id);
      const r = await pending;
      tally[cancelled ? 'cancelTrue' : 'cancelFalse'] += 1;
      assert.ok(r.outcome === 'EXITED' || r.outcome === 'CANCELLED', r.outcome);
      tally[r.outcome] += 1;
      if (r.outcome === 'EXITED') assert.ok(r.exitCode === 0 && r.signal === null, 'EXITED means the child finished by itself');
      if (r.outcome === 'CANCELLED') assert.ok(cancelled, 'CANCELLED only when this cancel call took effect');
      if (!cancelled) assert.equal(r.outcome, 'EXITED');
      const pid = pidOf(r);
      if (pid) assert.equal(alive(pid), false);
      await host.close();
    }
    t.diagnostic('race tally ' + JSON.stringify(tally));
  });

  it('wrong-run cancel never disturbs an active run: it still completes by itself', async () => {
    const host = mk();
    const id = uid();
    const pending = host.run(req(['sleep', '1200'], { runId: id }));
    await sleep(300);
    for (let i = 0; i < 5; i += 1) assert.equal(await host.cancel(uid()), false);
    const r = await pending;
    assert.equal(r.outcome, 'EXITED');
    assert.equal(r.exitCode, 0);
  });

  it('CONTROL: the fixture cannot be told to run arbitrary code or write arbitrary paths', async () => {
    const host = mk();
    const outside = join(ROOT, '.switchyard-dev', 'cache', 'sw044-outside', 'owned.txt');
    for (const args of [['write-owned', outside], ['write-owned', join(sibling, 'other-name.txt')], ['write-owned', 'relative\\owned.txt'],
      ['attempt-escape', join(ROOT, 'package.json')], ['attempt-escape', join(sibling, '..', '..', '..', 'sibling-write.txt')], ['unknown-mode'], ['echo', '0', 'x'], ['echo', '99', 'plain'], ['sleep', '999999'], ['flood', 'both']]) {
      const r = await host.run(req(args));
      assert.equal(r.exitCode, 64, JSON.stringify(args));
      assert.match(r.stderrUtf8, /FIXTURE_REJECTED/);
    }
    assert.equal(existsSync(join(ROOT, '.switchyard-dev', 'cache', 'sw044-outside')), false);
    assert.equal(existsSync(join(sibling, 'other-name.txt')), false);
  });

  it('UNSANDBOXED CONTROL: a child may write inside the scratch tree and ALSO to a sibling outside its approved cwd, so cwd and shell:false confine nothing', async (t) => {
    const host = mk();
    const owned = join(tmp, 'owned.txt');
    const w = await host.run(req(['write-owned', owned]));
    assert.equal(w.exitCode, 0);
    assert.equal(readFileSync(owned, 'utf8'), 'SW041_OWNED\n');
    const target = join(sibling, 'sibling-write.txt');
    const before = readdirSync(repo).sort().join('|');
    const r = await host.run(req(['attempt-escape', target]));
    assert.equal(r.exitCode, 0);
    const wrote = existsSync(target);
    t.diagnostic(`UNSANDBOXED_SIBLING_WRITE_${wrote ? 'OBSERVED' : 'NOT_OBSERVED'}: stdout=${r.stdoutUtf8.trim()}`);
    assert.equal(wrote, true, 'expected limitation: the unsandboxed child wrote outside its approved root (task-owned sibling)');
    assert.equal(readFileSync(target, 'utf8'), 'SW041_SIBLING\n');
    assert.equal(readdirSync(repo).sort().join('|'), before, 'the approved worktree itself was not changed by these controls');
    // exclusive create: a second run cannot overwrite it
    const again = await host.run(req(['attempt-escape', target]));
    assert.match(again.stdoutUtf8, /DENIED/);
  });

  it('PROCESS HYGIENE: no fixture process and no leaked handle remain after all runs and closes', async () => {
    for (const h of hosts) await h.close();
    await sleep(500);
    assert.equal(fixtureProcessCount(), 0, 'no node process running the fixture remains');
    assert.equal(procWraps(), 0, 'no child-process handle is held by the test process');
  });
});
