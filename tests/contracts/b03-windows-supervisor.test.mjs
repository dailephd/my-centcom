import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, copyFileSync, renameSync, unlinkSync, openSync, closeSync, readdirSync, readSync, writeSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost, ProcessHostError } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor, HelperProtocolDecoder, encodeFrame, encodeLaunchRequest, SupervisorError, MAX_FRAME_BYTES } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-046 B03-F contract tests: the C06 Windows Job-supervised launch backend, driven through the EXISTING
 * boundedProcessHost with a trusted constructor-supplied supervisor. All processes are task-owned benign fixtures
 * (tests/fixtures/b03WindowsSupervisorFixture.mjs, or the native test-hooks helper copy) inside .switchyard-dev/cache/sw046.
 * No agent, no model, no shell. These tests prove PROCESS SUPERVISION only: they do not establish filesystem confinement
 * (a Job-supervised fixture below deliberately writes outside its worktree), private-database isolation, or atomic
 * image identity. They need a real Windows host; they do not use mocks for the Win32 behavior.
 */

const WIN = process.platform === 'win32';
const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw046');
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'b03WindowsSupervisorFixture.mjs');
const EXE = realpathSync.native(process.execPath);
const sha256File = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const EXE_SHA = sha256File(EXE);
const SYSTEM_ROOT = process.env.SystemRoot;
const PS = join(SYSTEM_ROOT ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uid = () => 'run.' + randomBytes(12).toString('hex');
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

let run, repo, tmp, nativeDir, prod, hooks, sup;
const hosts = [];
const children = [];

function psq(script) {
  return execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp } });
}
/** pid -> process creation FILETIME for processes that exist now. */
function identities(pids) {
  if (pids.length === 0) return new Map();
  const out = psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }; exit 0`);
  return new Map(out.split(/\r?\n/).filter(Boolean).map((l) => l.split(':')).map(([p, t]) => [Number(p), t]));
}
/** true when a process with the SAME pid AND creation time still exists. */
const stillThere = (before, nowMap) => [...before].filter(([p, t]) => nowMap.get(p) === t).map(([p]) => p);
const treePids = (dir, tag) => readdirSync(dir).filter((f) => f.startsWith(tag + '-n') && f.endsWith('.pid')).map((f) => Number(readFileSync(join(dir, f), 'utf8')));
async function waitForTree(dir, tag, n, ms) {
  // default ceiling: the original 12 s, or 4x the measured formation latency + 6 s when this machine is slower (SW-054)
  ms ??= Math.max(12000, (await measureFormationMs()) * 4 + 6000);
  const end = Date.now() + ms;
  while (Date.now() < end) { try { if (treePids(dir, tag).length >= n) return treePids(dir, tag); } catch { /* not yet */ } await sleep(100); }
  throw new Error('tree did not form: ' + (existsSync(dir) ? readdirSync(dir).join(',') : 'no dir'));
}
/**
 * SW-054: measured (not guessed) time for THIS machine, under its CURRENT load, to form the 3-process detached tree. A host timeout that
 * starts at launch must not race tree formation: when it did (fixed 3500 ms) the full suite failed with 'tree did not form' although the
 * supervisor behaved correctly. The result is memoized per process; the calibration tree is cancelled (the Job removes it) as soon as it formed.
 */
let formationMs;
async function measureFormationMs() {
  if (formationMs !== undefined) return formationMs;
  const dir = join(run, 'tr-calibrate'); mkdirSync(dir);
  const host = mk(); const id = uid();
  const t0 = Date.now();
  const p = host.run(req(['tree', '2', dir, 'CAL', '25000'], { runId: id }));
  const end = t0 + 60000;
  while (Date.now() < end) { try { if (treePids(dir, 'CAL').length >= 3) break; } catch { /* not yet */ } await sleep(25); }
  const took = Date.now() - t0;
  assert.ok(treePids(dir, 'CAL').length >= 3, 'calibration tree must form within 60 s');
  assert.equal(await host.cancel(id), true);
  await p;
  formationMs = took;
  return took;
}
async function expectGone(before, label, waitMs = 6000) {
  const end = Date.now() + waitMs;
  let left;
  do { left = stillThere(before, identities([...before.keys()])); if (left.length === 0) return; await sleep(250); } while (Date.now() < end);
  assert.deepEqual(left, [], `${label}: members still alive by pid+creation time`);
}

function mkSup(testHooks = false, helper = (testHooks ? hooks : prod)) { return createWindowsJobSupervisor({ helperPath: helper.helperPath, helperSha256: helper.helperSha256 }); }
function mk({ limits, testHooks = false, exe = EXE, sha = EXE_SHA, supervisor } = {}) {
  const h = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: exe, approvedExecutableSha256: sha, limits, supervisor: supervisor === null ? undefined : (supervisor ?? mkSup(testHooks)) });
  hosts.push(h);
  return h;
}
const env = () => ({ SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp });
const req = (args, over = {}) => ({ runId: uid(), executablePath: EXE, args: [FIXTURE, ...args], cwd: repo, environment: env(), ...over });
const code = async (fn) => { try { await fn(); } catch (e) { return (e instanceof ProcessHostError || e instanceof SupervisorError) && e.message === e.code ? e.code : 'OTHER:' + e?.message; } return 'NO_ERROR'; };

// ---------- raw client for the native helper (protocol and fault-injection tests) ----------
function field(tag, text) { const b = Buffer.from(text, 'utf8'); const h = Buffer.alloc(5); h[0] = tag; h.writeUInt32LE(b.length, 1); return Buffer.concat([h, b]); }
function launchPayload({ exe, sha, cwd = repo, args = [], envs = Object.entries(env()).map(([k, v]) => `${k}=${v}`), hook, raw = [] }) {
  const parts = [field(1, exe), field(2, sha), field(3, cwd), ...args.map((a) => field(4, a)), ...envs.map((e) => field(5, e)), ...raw];
  if (hook) parts.push(field(9, hook));
  return Buffer.concat(parts);
}
function rawClient(helper, bytes, { sendAfterMs, sendAfter, closeStdinAfterMs, timeoutMs = 20000 } = {}) {
  return new Promise((resolveP) => {
    const p = spawn(helper.helperPath, [], { cwd: dirname(helper.helperPath), env: { SystemRoot: SYSTEM_ROOT, WINDIR: SYSTEM_ROOT, TEMP: tmp, TMP: tmp }, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
    children.push(p);
    const frames = []; let buf = Buffer.alloc(0); const events = [];
    p.stdout.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 8) { const len = buf.readUInt32LE(4); if (buf.length < 8 + len) break; frames.push({ type: String.fromCharCode(buf[3]), payload: buf.subarray(8, 8 + len).toString('utf8') }); events.push(frames.at(-1)); buf = buf.subarray(8 + len); }
    });
    p.stdin.on('error', () => undefined);
    p.stdin.write(bytes);
    if (sendAfter) setTimeout(() => { try { p.stdin.write(sendAfter); } catch { /* gone */ } }, sendAfterMs ?? 0);
    if (closeStdinAfterMs !== undefined) setTimeout(() => { try { p.stdin.end(); } catch { /* gone */ } }, closeStdinAfterMs);
    const t = setTimeout(() => { try { p.kill(); } catch { /* gone */ } }, timeoutMs);
    p.once('close', (c) => { clearTimeout(t); resolveP({ frames, exit: c, trailing: buf.length, on: (type) => frames.find((f) => f.type === type) }); });
    events.push = events.push.bind(events);
    void p;
  });
}
const kv = (f) => Object.fromEntries((f?.payload ?? '').split('\n').filter(Boolean).map((l) => l.split(/=(.*)/s).slice(0, 2)));
const types = (r) => r.frames.map((f) => f.type).join('');

before(() => {
  assert.ok(WIN, 'these tests need real Windows');
  assert.ok(existsSync(join(SCRATCH, '.sw046-owner')), 'task-owned SW-046 scratch root must exist');
  run = join(SCRATCH, 'ct-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw046-owner'), 'owned by b03-windows-supervisor.test.mjs\n', { flag: 'wx' });
  repo = join(run, 'repo'); tmp = join(run, 'tmp'); nativeDir = join(run, 'native');
  for (const d of [repo, tmp, nativeDir]) mkdirSync(d);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
  // The native helper is built from tracked text with the pinned in-box compiler into this run's directory.
  buildSupervisor({ outDir: nativeDir });
  buildSupervisor({ outDir: nativeDir, testHooks: true });
  prod = verifyBuild(nativeDir, false);
  hooks = verifyBuild(nativeDir, true);
  sup = mkSup(false);
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  for (const c of children) { try { c.kill(); } catch { /* gone */ } }
  await sleep(300);
  if (run && existsSync(join(run, '.sw046-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-046 native build identity (Gate P1)', () => {
  it('builds from tracked text with the absolute pinned in-box compiler and records inputs and outputs', () => {
    const m = prod.meta;
    assert.match(m.compilerPath, /^[A-Za-z]:\\.*\\v4\.0\.30319\\csc\.exe$/);
    assert.match(m.compilerSha256, /^[0-9a-f]{64}$/);
    assert.match(m.sourceSha256, /^[0-9a-f]{64}$/);
    assert.equal(m.sourceSha256, sha256File(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'windows', 'supervisorMain.cs')));
    assert.equal(m.outputSha256, sha256File(prod.helperPath));
    assert.equal(m.byteReproducibleOutput, false, 'output bytes are not reproducible with the C# 5 compiler; inputs are pinned and the output digest is recorded');
    assert.equal(m.testHooks, false);
    assert.equal(hooks.meta.testHooks, true);
    assert.notEqual(hooks.helperSha256, prod.helperSha256, 'the test-hooks build is a separate executable');
    assert.ok(!readFileSync(prod.helperPath).includes(Buffer.from('assign-invalid-job', 'utf16le')) && !readFileSync(prod.helperPath).includes(Buffer.from('assign-invalid-job')), 'production binary has no fault-injection hook');
    assert.ok(readFileSync(hooks.helperPath).includes(Buffer.from('assign-invalid-job', 'utf16le')), 'test-hooks binary has it');
  });
  it('refuses a stale or altered build and an output directory outside the ignored locations', () => {
    const d = join(run, 'native-stale'); mkdirSync(d);
    copyFileSync(prod.helperPath, join(d, 'supervisor.exe'));
    writeFileSync(join(d, 'supervisor.exe.build.json'), JSON.stringify({ ...prod.meta, sourceSha256: '0'.repeat(64) }));
    assert.throws(() => verifyBuild(d, false), /BUILD_STALE_SOURCE_CHANGED/);
    writeFileSync(join(d, 'supervisor.exe.build.json'), JSON.stringify({ ...prod.meta, outputSha256: '1'.repeat(64) }));
    assert.throws(() => verifyBuild(d, false), /BUILD_OUTPUT_CHANGED/);
    assert.throws(() => buildSupervisor({ outDir: join(ROOT, 'apps', 'daemon', 'src') }), /OUT_DIR_NOT_ALLOWED/);
    assert.throws(() => buildSupervisor({ outDir: 'C:\\Windows\\Temp\\x' }), /OUT_DIR_NOT_ALLOWED/);
    assert.throws(() => buildSupervisor({ outDir: nativeDir, expectedCompilerSha256: 'f'.repeat(64) }), /COMPILER_DIGEST_MISMATCH/);
  });
});

describe('SW-046 positive: host -> helper -> benign fixture', () => {
  it('launches suspended, assigns to the Job before resume, relays separate streams and confirms the tree gone', async () => {
    const host = mk();
    const r = await host.run(req(['echo', '3']));
    assert.equal(r.outcome, 'EXITED');
    assert.equal(r.exitCode, 3);
    assert.equal(r.stdoutUtf8, 'ECHO_OUT_1\nECHO_OUT_2\n');
    assert.equal(r.stderrUtf8, 'ECHO_ERR_1\nECHO_ERR_2\n');
    assert.equal(r.processTreeTerminated, true);
    const s = r.supervision;
    assert.deepEqual({ launched: s.processLaunched, rootExited: s.rootExited, jobBeforeResume: s.jobAssignedBeforeResume, tree: s.knownTreeTerminatedAndChecked, digest: s.executableDigestPrechecked, protocol: s.protocol, failure: s.helperFailureCode },
      { launched: true, rootExited: true, jobBeforeResume: true, tree: true, digest: true, protocol: 'OK', failure: null });
    assert.deepEqual([s.atomicImageIdentity, s.osFilesystemConfinement, s.privateDatabaseIsolation], ['NOT_VERIFIED', 'NOT_VERIFIED', 'NOT_VERIFIED']);
    assert.ok(s.totalProcessesEverInJob >= 1);
    assert.ok(Object.isFrozen(r) && Object.isFrozen(r.supervision));
    assert.ok(!/[A-Za-z]:\\/.test(JSON.stringify(r.supervision)), 'evidence carries no path');
  });
  it('passes exact argv, cwd and only the allowlisted environment; multi-byte output survives', async () => {
    const host = mk();
    const r = await host.run(req(['info', 'a b', 'c"d', '€é😀', 'back\\slash\\', '']));
    const info = JSON.parse(r.stdoutUtf8);
    assert.deepEqual(info.argv, ['a b', 'c"d', '€é😀', 'back\\slash\\', '']);
    assert.equal(info.cwd.toLowerCase(), repo.toLowerCase());
    for (const parentOnly of ['OPENAI_API_KEY', 'CLAUDE_CODE_TOKEN', 'CODEX_HOME', 'ANTHROPIC_API_KEY']) assert.ok(!info.envKeys.includes(parentOnly));
    const u = await host.run(req(['unicode']));
    assert.equal(u.stdoutUtf8, 'héllo € 😀\n');
  });
  it('keeps the original plain-spawn behavior (no supervision record) when no supervisor is supplied', async () => {
    const host = mk({ supervisor: null });
    const r = await host.run(req(['echo', '0']));
    assert.equal(r.outcome, 'EXITED');
    assert.equal('supervision' in r, false);
    assert.equal(r.processTreeTerminated, null);
  });
});

describe('SW-046 detached descendants: natural exit, cancel, timeout, helper death, owner death', () => {
  it('root exits leaving DETACHED descendants: the Job removes them and the result proves it by pid+creation time', async () => {
    const dir = join(run, 'tr-leave'); mkdirSync(dir);
    // the root must outlive tree formation (it exits on its own after rootMs, leaving the detached descendants): scale from the measurement, never below 3.5 s;
    // the host's own deadline must in turn exceed the root lifetime (it is not what this test is about), so it scales with it (host maximum is 120 s)
    const rootMs = Math.min(20000, Math.max(3500, (await measureFormationMs()) * 2 + 2000));
    const host = mk({ limits: { timeoutMs: Math.min(120000, rootMs + 60000) } });
    const p = host.run(req(['leave', '2', dir, 'L1', '25000', String(rootMs)]));
    const pids = await waitForTree(dir, 'L1', 3);
    const before = identities(pids);
    assert.equal(before.size, 3, 'three tree members exist while the root is still running');
    const r = await p;
    assert.equal(r.outcome, 'EXITED');
    assert.equal(r.processTreeTerminated, true);
    assert.ok(r.supervision.trackedJobMembersAtTermination >= 2, 'descendants were still alive and were tracked at root exit');
    await expectGone(before, 'natural exit with leftovers');
  });
  it('explicit cancel terminates the whole tree and is reported as CANCELLED with confirmed cleanup', async () => {
    const dir = join(run, 'tr-cancel'); mkdirSync(dir);
    const host = mk(); const id = uid();
    const p = host.run(req(['tree', '2', dir, 'C1', '25000'], { runId: id }));
    const before = identities(await waitForTree(dir, 'C1', 3));
    assert.equal(await host.cancel(id), true);
    const r = await p;
    assert.equal(r.outcome, 'CANCELLED');
    assert.equal(r.processTreeTerminated, true);
    assert.equal(r.supervision.cancelRequestedWhileRunning, true);
    await expectGone(before, 'cancel');
    assert.equal(await host.cancel(id), false, 'a terminal run cannot be cancelled again (repeated cancellation is inert)');
  });
  it('timeout terminates the whole tree', async (t) => {
    const dir = join(run, 'tr-timeout'); mkdirSync(dir);
    // The host timeout starts at launch, so it must be comfortably longer than the measured formation latency (see measureFormationMs):
    // 3x the measurement plus 3 s, never below the original 3.5 s, capped below the fixture's 25 s tree life.
    const formed = await measureFormationMs();
    const timeoutMs = Math.min(20000, Math.max(3500, formed * 3 + 3000));
    t.diagnostic(`tree formation measured ${formed} ms; host timeout ${timeoutMs} ms`);
    const host = mk({ limits: { timeoutMs } });
    const p = host.run(req(['tree', '2', dir, 'T1', '25000']));
    const before = identities(await waitForTree(dir, 'T1', 3, timeoutMs));
    const r = await p;
    assert.equal(r.outcome, 'TIMEOUT');
    assert.equal(r.processTreeTerminated, true);
    assert.equal(before.size, 3, 'the whole three-member tree existed when the timeout fired');
    await expectGone(before, 'timeout');
  });
  it('CONTROL: without the supervisor a root-only kill leaves detached descendants alive (the defect this backend removes)', async () => {
    const dir = join(run, 'tr-control'); mkdirSync(dir);
    const host = mk({ supervisor: null }); const id = uid();
    const p = host.run(req(['tree', '2', dir, 'K1', '9000'], { runId: id }));
    const before = identities(await waitForTree(dir, 'K1', 3));
    assert.equal(await host.cancel(id), true);
    const r = await p;
    assert.equal(r.outcome, 'CANCELLED');
    assert.equal(r.processTreeTerminated, null, 'the plain host honestly does not claim tree termination');
    await sleep(800);
    const left = stillThere(before, identities([...before.keys()]));
    assert.ok(left.length >= 1, 'at least one detached descendant survived the root-only kill: ' + left.join(','));
    // exact-PID cleanup of owned fixture processes (identity re-confirmed immediately before each kill)
    for (const [pid, t] of identities(left)) if (before.get(pid) === t) { try { process.kill(pid); } catch { /* gone */ } }
    await expectGone(before, 'control cleanup');
  });
  it('helper killed abruptly: the OS closes the Job handle and the tree dies (kill-on-close)', async () => {
    const dir = join(run, 'tr-helperkill'); mkdirSync(dir);
    const child = sup.spawn({ exe: EXE, sha256: EXE_SHA, cwd: repo, args: [FIXTURE, 'tree', '2', dir, 'H1', '25000'], env: env() });
    child.on('error', () => undefined); child.stdout.resume(); child.stderr.resume();
    const before = identities(await waitForTree(dir, 'H1', 3));
    assert.ok(child.kill('SIGKILL'));
    await expectGone(before, 'helper death');
  });
  it('JS owner killed abruptly: the helper sees stdin EOF and the Job removes the tree', async () => {
    const dir = join(run, 'tr-owner'); mkdirSync(dir);
    const owner = spawn(EXE, [FIXTURE, 'owner', repo, tmp, dir, prod.helperPath, prod.helperSha256, 'O1'], { cwd: ROOT, env: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp }, shell: false, windowsHide: true, stdio: 'ignore' });
    children.push(owner);
    const before = identities(await waitForTree(dir, 'O1', 3));
    owner.kill(); // TerminateProcess: no cleanup handlers run
    await expectGone(before, 'owner death');
  });
});

describe('SW-046 fail-closed startup and verification negatives', () => {
  it('rejects a changed or missing helper and never falls back to a plain spawn', async () => {
    const d = join(run, 'helper-copy'); mkdirSync(d);
    const hp = join(d, 'supervisor.exe'); copyFileSync(prod.helperPath, hp);
    const local = createWindowsJobSupervisor({ helperPath: hp, helperSha256: prod.helperSha256 });
    const host = mk({ supervisor: local });
    const fd = openSync(hp, 'r+'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, 2000); writeSync(fd, Buffer.from([b[0] ^ 0xff]), 0, 1, 2000); closeSync(fd);
    const before = procWraps();
    assert.equal(await code(() => host.run(req(['echo', '0']))), 'SUPERVISOR_UNAVAILABLE');
    assert.ok(procWraps() <= before, 'no process of any kind was created (the count can only fall as earlier handles drain)');
    const wrong = createWindowsJobSupervisor({ helperPath: prod.helperPath, helperSha256: '2'.repeat(64) });
    assert.equal(await code(() => mk({ supervisor: wrong }).run(req(['echo', '0']))), 'SUPERVISOR_UNAVAILABLE');
    for (const bad of [{ helperPath: 'supervisor.exe', helperSha256: prod.helperSha256 }, { helperPath: join(d, 'missing.exe'), helperSha256: prod.helperSha256 }, { helperPath: prod.helperPath, helperSha256: 'zz' }, null, { helperPath: d, helperSha256: prod.helperSha256 }]) {
      assert.equal(await code(() => createWindowsJobSupervisor(bad)), 'HELPER_CONFIG_INVALID');
    }
    // a forged object is not a supervisor
    assert.equal(await code(() => createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, supervisor: { kind: 'WINDOWS_JOB_SUPERVISOR', verifyHelper: async () => undefined, spawn: () => null } })), 'CONFIG_INVALID');
  });
  it('rejects request keys that try to select a backend, a helper or a digest', async () => {
    const host = mk();
    for (const extra of [{ supervisor: {} }, { helperPath: prod.helperPath }, { helperSha256: prod.helperSha256 }, { approvedExecutableSha256: EXE_SHA }, { backend: 'plain' }, { env: {} }]) {
      const before = procWraps();
      assert.equal(await code(() => host.run(req(['echo', '0'], extra))), 'REQUEST_INVALID');
      assert.equal(procWraps(), before);
    }
  });
  it('rejects a changed target (same size, file id, mtime) and a replaced target before any process exists', async () => {
    const t = join(run, 'target.exe'); copyFileSync(hooks.helperPath, t);
    const sha = sha256File(t);
    const host = mk({ exe: t, sha, testHooks: false });
    const fd = openSync(t, 'r+'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, 0x80); writeSync(fd, Buffer.from([b[0] ^ 0x01]), 0, 1, 0x80); closeSync(fd);
    const before = procWraps();
    assert.equal(await code(() => host.run({ runId: uid(), executablePath: t, args: ['sleep', '100'], cwd: repo, environment: env() })), 'EXECUTABLE_DIGEST_MISMATCH');
    renameSync(t, t + '.old'); copyFileSync(t + '.old', t);
    assert.equal(await code(() => host.run({ runId: uid(), executablePath: t, args: ['sleep', '100'], cwd: repo, environment: env() })), 'EXECUTABLE_MISMATCH');
    assert.equal(procWraps(), before);
  });
  it('rejects wrong cwd, bad argv and a bad environment before any helper is started', async () => {
    const host = mk();
    const before = procWraps();
    assert.equal(await code(() => host.run(req(['echo', '0'], { cwd: tmp }))), 'CWD_NOT_APPROVED_ROOT');
    assert.equal(await code(() => host.run(req(['echo', '0\n']))), 'ARGV_INVALID');
    assert.equal(await code(() => host.run(req(['echo', '0'], { environment: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp, SECRET: 'x' } }))), 'ENV_INVALID');
    assert.equal(procWraps(), before);
  });
  it('the helper itself refuses a wrong digest: no process is created and a fixed failure code is returned', async () => {
    const marker = join(run, 'm-wrongsha'); mkdirSync(marker);
    const r = await rawClient(prod, encodeFrame('L', launchPayload({ exe: EXE, sha: '3'.repeat(64), args: [FIXTURE, 'marker', join(marker, 'marker.txt')] })));
    assert.equal(kv(r.on('F')).code, 'EXECUTABLE_DIGEST_MISMATCH');
    assert.ok(!r.on('H') && !r.on('S'), 'no held/started frame');
    assert.equal(types(r), 'FZ');
    assert.notEqual(r.exit, 0);
    assert.equal(existsSync(join(marker, 'marker.txt')), false);
  });
  it('the helper rejects malformed requests and frames with a fixed code and no launch', async () => {
    const good = { exe: EXE, sha: EXE_SHA };
    const hdr = (type, len, ver = 1, magic = 'MC') => { const h = Buffer.alloc(8); h.write(magic, 0, 'latin1'); h[2] = ver; h[3] = type.charCodeAt(0); h.writeUInt32LE(len, 4); return h; };
    const cases = [
      ['oversize frame', hdr('L', MAX_FRAME_BYTES + 1), 'FRAME_TOO_LARGE'],
      ['bad version', Buffer.concat([hdr('L', 0, 2)]), 'BAD_VERSION'],
      ['bad magic', hdr('L', 0, 1, 'XX'), 'BAD_MAGIC'],
      ['unknown first type', encodeFrame('Q', Buffer.alloc(0)), 'PROTOCOL_ERROR'],
      ['cancel as first frame', encodeFrame('C', Buffer.alloc(0)), 'PROTOCOL_ERROR'],
      ['empty request', encodeFrame('L', Buffer.alloc(0)), 'REQUEST_INVALID'],
      ['relative cwd', encodeFrame('L', launchPayload({ ...good, cwd: 'relative' })), 'REQUEST_INVALID'],
      ['traversal in exe', encodeFrame('L', launchPayload({ exe: EXE.replace(/\\/g, '\\..\\x\\..\\'), sha: good.sha })), 'REQUEST_INVALID'],
      ['UNC exe', encodeFrame('L', launchPayload({ exe: '\\\\server\\share\\a.exe', sha: good.sha })), 'REQUEST_INVALID'],
      ['forward slash in exe path', encodeFrame('L', launchPayload({ exe: EXE.replace(/\\/g, '/'), sha: good.sha })), 'REQUEST_INVALID'],
      ['alternate data stream in exe path', encodeFrame('L', launchPayload({ exe: EXE + ':stream', sha: good.sha })), 'REQUEST_INVALID'],
      ['wildcard in cwd', encodeFrame('L', launchPayload({ ...good, cwd: repo + '\\*' })), 'REQUEST_INVALID'],
      ['short digest', encodeFrame('L', launchPayload({ exe: EXE, sha: 'abc' })), 'REQUEST_INVALID'],
      ['control char in arg', encodeFrame('L', launchPayload({ ...good, args: ['a\u0001b'] })), 'REQUEST_INVALID'],
      ['invalid utf-8', encodeFrame('L', Buffer.concat([Buffer.from([1, 2, 0, 0, 0, 0xc3, 0x28]), field(2, EXE_SHA), field(3, repo)])), 'REQUEST_INVALID'],
      ['duplicate exe tag', encodeFrame('L', Buffer.concat([launchPayload(good), field(1, EXE)])), 'REQUEST_INVALID'],
      ['unknown tag', encodeFrame('L', Buffer.concat([launchPayload(good), field(7, 'x')])), 'REQUEST_INVALID'],
      ['production build rejects the test-hook tag', encodeFrame('L', launchPayload({ ...good, hook: 'assign-invalid-job' })), 'REQUEST_INVALID'],
      ['too many arguments', encodeFrame('L', launchPayload({ ...good, args: Array.from({ length: 65 }, () => 'a') })), 'REQUEST_INVALID'],
      ['bad env name', encodeFrame('L', launchPayload({ ...good, envs: ['1BAD=x'] })), 'REQUEST_INVALID'],
      ['field length beyond payload', encodeFrame('L', Buffer.from([1, 0xff, 0xff, 0, 0, 1])), 'REQUEST_INVALID'],
    ];
    for (const [label, bytes, expected] of cases) {
      const r = await rawClient(prod, bytes, { closeStdinAfterMs: 50 });
      assert.equal(kv(r.on('F')).code, expected, label);
      assert.equal(types(r), 'FZ', label);
      assert.notEqual(r.exit, 0, label);
    }
    const trunc = await rawClient(prod, hdr('L', 100).subarray(0, 5), { closeStdinAfterMs: 50 });
    assert.equal(kv(trunc.on('F')).code, 'FRAME_TRUNCATED');
    const emptyEof = await rawClient(prod, Buffer.alloc(0), { closeStdinAfterMs: 50 });
    assert.equal(kv(emptyEof.on('F')).code, 'PROTOCOL_ERROR');
  });
  it('rejects an oversize request on the Node side before any helper process exists', () => {
    const before = procWraps();
    assert.throws(() => encodeLaunchRequest({ exe: EXE, sha256: EXE_SHA, cwd: repo, args: Array.from({ length: 5 }, () => 'x'.repeat(16000)), env: env() }), (e) => e instanceof SupervisorError && e.code === 'HELPER_CONFIG_INVALID');
    assert.equal(procWraps(), before);
  });
});

describe('SW-046 injected Win32 failures (test-hooks helper only): fail closed, never resume, never leave a suspended child', () => {
  for (const [hook, expectedCode] of [['assign-invalid-job', 'ASSIGN_FAILED'], ['resume-invalid-thread', 'RESUME_FAILED'], ['job-set-invalid', 'JOB_LIMIT_FAILED']]) {
    it(`${hook} -> ${expectedCode}: the target never executes`, async () => {
      const d = join(run, 'inj-' + hook); mkdirSync(d);
      const r = await rawClient(hooks, encodeFrame('L', launchPayload({ exe: EXE, sha: EXE_SHA, args: [FIXTURE, 'marker', join(d, 'marker.txt')], hook })));
      const f = kv(r.on('F'));
      assert.equal(f.code, expectedCode);
      assert.ok(Number(f.win32) > 0, 'a real Win32 error code was captured: ' + f.win32);
      assert.ok(!r.on('S'), 'never reported started');
      assert.notEqual(r.exit, 0);
      await sleep(1200);
      assert.equal(existsSync(join(d, 'marker.txt')), false, 'the suspended target was terminated and never executed');
    });
  }
  it('a cancel that arrives before resume aborts the launch: the target never executes', async () => {
    const d = join(run, 'inj-cancel'); mkdirSync(d);
    const r = await rawClient(hooks, encodeFrame('L', launchPayload({ exe: EXE, sha: EXE_SHA, args: [FIXTURE, 'marker', join(d, 'marker.txt')], hook: 'pause-after-hold:1500' })), { sendAfterMs: 300, sendAfter: encodeFrame('C', Buffer.alloc(0)) });
    assert.equal(kv(r.on('F')).code, 'CANCELLED_BEFORE_RESUME');
    assert.ok(!r.on('S'));
    await sleep(800);
    assert.equal(existsSync(join(d, 'marker.txt')), false);
  });
  it('nested-Job incompatibility: NOT_VERIFIED here (no safe way to create a refusing parent Job); an assign failure takes the same fail-closed path as the injected one', () => {
    assert.ok(true);
  });
});

describe('SW-046 protective handle: in-place write, rename and delete are refused while the helper holds the pinned file', () => {
  it('exact OS errors recorded; the honest image then runs', async () => {
    const target = join(run, 'held.exe'); copyFileSync(hooks.helperPath, target);
    const sha = sha256File(target);
    const evil = join(run, 'evil.exe'); copyFileSync(EXE_SHA && hooks.helperPath, evil); { const fd = openSync(evil, 'r+'); writeSync(fd, Buffer.from([0x41]), 0, 1, 0x80); closeSync(fd); }
    const outcomes = {};
    const p = rawClient(hooks, encodeFrame('L', launchPayload({ exe: target, sha, args: ['sleep', '300'], hook: 'pause-after-hold:2500' })));
    await sleep(900); // the helper has hashed the file and is paused while holding it open FileShare.Read
    const attempt = (label, fn) => { try { fn(); outcomes[label] = 'SUCCEEDED'; } catch (e) { outcomes[label] = e.code ?? 'ERR'; } };
    attempt('inPlaceWrite', () => { const fd = openSync(target, 'r+'); closeSync(fd); });
    attempt('overwriteFile', () => copyFileSync(evil, target));
    attempt('renameAway', () => renameSync(target, target + '.moved'));
    attempt('delete', () => unlinkSync(target));
    const r = await p;
    for (const k of ['inPlaceWrite', 'overwriteFile', 'renameAway', 'delete']) assert.notEqual(outcomes[k], 'SUCCEEDED', k + ' must be refused: ' + JSON.stringify(outcomes));
    assert.ok(r.on('S'), 'the pinned honest image ran after the attempts');
    assert.equal(sha256File(target), sha, 'bytes unchanged');
    writeFileSync(join(SCRATCH, 'logs', 'protective-handle-errors.txt'), JSON.stringify(outcomes) + '\n');
  });
});

describe('SW-046 breakaway and handle inheritance (native test fixture under the Job)', () => {
  it('CREATE_BREAKAWAY_FROM_JOB from a Job member fails with access denied, and the child holds no Job handle', async () => {
    const t = join(run, 'native-fixture.exe'); copyFileSync(hooks.helperPath, t);
    const host = mk({ exe: t, sha: sha256File(t) });
    const d = join(run, 'bk'); mkdirSync(d);
    const r1 = await host.run({ runId: uid(), executablePath: t, args: ['breakaway', d], cwd: repo, environment: env() });
    assert.equal(r1.outcome, 'EXITED');
    const text = readFileSync(join(d, 'breakaway.txt'), 'utf8');
    assert.match(text, /inJob=True/);
    assert.match(text, /FAILED win32=5/, text);
    const r2 = await host.run({ runId: uid(), executablePath: t, args: ['handles', d], cwd: repo, environment: env() });
    assert.equal(r2.outcome, 'EXITED');
    const census = readFileSync(join(d, 'handles.txt'), 'utf8');
    assert.ok(!/Job=/.test(census), 'no Job-type handle is visible in the target: ' + census);
    assert.equal(r1.processTreeTerminated, true);
  });
});

describe('SW-046 resource bounds and honest outcomes', () => {
  it('one active run, duplicate ids, cancel before launch, idempotent close', async () => {
    const host = mk(); const a = uid();
    const p = host.run(req(['tree', '0', join(run, 'rb'), 'R1', '3000'], { runId: a })).catch((e) => e);
    mkdirSync(join(run, 'rb'), { recursive: true });
    assert.equal(await code(() => host.run(req(['echo', '0']))), 'HOST_BUSY');
    assert.equal(await code(() => host.run(req(['echo', '0'], { runId: a }))), 'DUPLICATE_RUN_ID');
    assert.equal(await host.cancel(a), true);
    const r = await p;
    assert.ok(r.outcome === 'CANCELLED' || r.outcome === 'EXITED');
    const c1 = host.close(); const c2 = host.close(); assert.equal(c1, c2); await c1;
    assert.equal(await code(() => host.run(req(['echo', '0']))), 'HOST_CLOSED');
  });
  it('close while a tree is running cancels it and confirms cleanup', async () => {
    const dir = join(run, 'tr-close'); mkdirSync(dir);
    const host = mk();
    const p = host.run(req(['tree', '2', dir, 'X1', '25000']));
    const before = identities(await waitForTree(dir, 'X1', 3));
    await host.close();
    const r = await p;
    assert.equal(r.outcome, 'CANCELLED');
    assert.equal(r.processTreeTerminated, true);
    await expectGone(before, 'close');
  });
  it('output caps end the run as OUTPUT_LIMIT_EXCEEDED with confirmed cleanup and no split character', async () => {
    for (const stream of ['stdout', 'stderr']) {
      const host = mk({ limits: { maxStdoutBytes: 1003, maxStderrBytes: 2001 } });
      const r = await host.run(req(['flood', stream]));
      assert.equal(r.outcome, 'OUTPUT_LIMIT_EXCEEDED', stream);
      assert.equal(stream === 'stdout' ? r.stdoutTruncated : r.stderrTruncated, true);
      assert.ok(!(stream === 'stdout' ? r.stdoutUtf8 : r.stderrUtf8).includes('\uFFFD'));
      assert.equal(r.processTreeTerminated, true);
    }
  });
  it('cancel/exit races stay truthful', async () => {
    const tally = { EXITED: 0, CANCELLED: 0 };
    for (let i = 0; i < 4; i += 1) {
      const host = mk(); const id = uid();
      const p = host.run(req(['tree', '0', join(run, 'rb'), 'Q' + i, String(900 + i * 150)], { runId: id }));
      await sleep(1000 + i * 100);
      await host.cancel(id);
      const r = await p;
      tally[r.outcome] += 1;
      assert.ok(['EXITED', 'CANCELLED'].includes(r.outcome), r.outcome);
      // A cancel that lands before the target resumed aborts the launch (nothing ever ran: null). Otherwise the tree is confirmed.
      if (r.supervision) assert.equal(r.processTreeTerminated, r.supervision.processLaunched ? true : null);
      else {
        // Hashing is asynchronous: cancellation can finish before the supervisor was ever called.
        // This is the host's documented non-launch result, never a claim that a process tree was reaped.
        assert.equal(r.outcome, 'CANCELLED'); assert.equal(r.exitCode, null); assert.equal(r.processTreeTerminated, null);
        assert.equal(r.stdoutUtf8, ''); assert.equal(r.stderrUtf8, '');
      }
    }
    assert.equal(tally.EXITED + tally.CANCELLED, 4);
  });
  it('NEGATIVE CONTROL: a Job-supervised fixture can still write outside its worktree (a Job is not filesystem isolation)', async () => {
    const sib = join(run, 'sibling'); mkdirSync(sib);
    const host = mk();
    const r = await host.run(req(['write-sibling', join(sib, 'sibling-write.txt')]));
    assert.equal(r.stdoutUtf8.trim(), 'WROTE sibling');
    assert.equal(existsSync(join(sib, 'sibling-write.txt')), true);
    assert.equal(r.supervision.osFilesystemConfinement, 'NOT_VERIFIED');
  });
});

describe('SW-046 hostile helper output (forged or broken frames) never becomes success', () => {
  const mkDecoder = () => {
    const seen = { data: [], started: 0, terminal: [], violations: [] };
    const d = new HelperProtocolDecoder({ data: (k, p) => { seen.data.push([k, p.length]); return true; }, started: () => { seen.started += 1; }, terminal: (l) => seen.terminal.push(l), violation: (k) => seen.violations.push(k) });
    return { d, seen };
  };
  const T = (type, text) => encodeFrame(type, Buffer.from(text, 'utf8'));
  const H = T('H', 'digestPrecheck=1\nshareMode=read-only\n');
  const S = (over = {}) => { const f = { pid: 123, createTime: '134384325649920663', assignedBeforeResume: 1, inJobConfirmed: 1, resumePrevCount: 1, activeBeforeResume: 1, imageVerified: 1, digestPrecheck: 1, ...over }; return T('S', Object.entries(f).map(([k, v]) => `${k}=${v}`).join('\n') + '\n'); };
  const X = T('X', 'exitCode=0\ncancelled=0\nownerGone=0\nprotocolViolation=0\nreadersJoined=1\n');
  const Tt = (allGone = 1, activeAfter = 0) => T('T', `total=3\nsnapshot=2\nallGone=${allGone}\nactiveAfter=${activeAfter}\nwaitMs=5\nreason=root-exit\n`);
  const Z = T('Z', 'ok=1\n');
  it('a well-formed stream is accepted and tree termination is true only with allGone=1 and activeAfter=0', () => {
    const { d, seen } = mkDecoder();
    d.feed(Buffer.concat([H, S(), encodeFrame('O', Buffer.from('hi')), X, Tt(), Z]));
    assert.equal(d.ev.protocol, 'OK'); assert.equal(d.ev.knownTreeTerminatedAndChecked, true); assert.equal(seen.started, 1); assert.deepEqual(seen.terminal, [true]);
    const b = mkDecoder(); b.d.feed(Buffer.concat([H, S(), X, Tt(0, 0), Z])); assert.equal(b.d.ev.knownTreeTerminatedAndChecked, false);
    const c = mkDecoder(); c.d.feed(Buffer.concat([H, S(), X, Tt(1, 1), Z])); assert.equal(c.d.ev.knownTreeTerminatedAndChecked, false);
  });
  it('byte-at-a-time delivery decodes identically', () => {
    const { d } = mkDecoder(); const all = Buffer.concat([H, S(), X, Tt(), Z]);
    for (const byte of all) d.feed(Buffer.from([byte]));
    assert.equal(d.ev.protocol, 'OK'); assert.equal(d.sawZ, true);
  });
  const bad = {
    'forged job assertion (assignedBeforeResume=0)': () => [H, S({ assignedBeforeResume: 0 })],
    'forged resume count': () => [H, S({ resumePrevCount: 2 })],
    'forged job membership': () => [H, S({ inJobConfirmed: 0 })],
    'started before held': () => [S()],
    'unknown frame type': () => [H, S(), encodeFrame('Q', Buffer.alloc(1))],
    'unknown field': () => [T('H', 'digestPrecheck=1\nshareMode=read-only\nextra=1\n')],
    'missing field': () => [T('H', 'digestPrecheck=1\n')],
    'duplicate field': () => [T('H', 'digestPrecheck=1\ndigestPrecheck=1\nshareMode=read-only\n')],
    'bad utf-8': () => [encodeFrame('H', Buffer.from([0xc3, 0x28]))],
    'path-like value': () => [T('F', 'code=C:\\Windows\nwin32=1\n')],
    'duplicate terminal frame': () => [H, S(), X, Tt(), Z, Z],
    'data after terminal': () => [H, S(), X, Tt(), Z, encodeFrame('O', Buffer.from('x'))],
    'terminal ok without tree report': () => [H, S(), X, Z],
    'stdout data before start': () => [H, encodeFrame('O', Buffer.from('x'))],
    'oversize length': () => [Buffer.from([0x4d, 0x43, 1, 0x4f, 0x01, 0x00, 0x01, 0x00])],
    'bad magic': () => [Buffer.from('XX\x01OAAAA', 'latin1')],
    'bad version': () => [Buffer.from([0x4d, 0x43, 9, 0x4f, 0, 0, 0, 0])],
    'helper reports it saw a bad control frame': () => [H, S(), T('X', 'exitCode=0\ncancelled=0\nownerGone=0\nprotocolViolation=1\nreadersJoined=1\n')],
    'non-numeric exit code': () => [H, S(), T('X', 'exitCode=abc\ncancelled=0\nownerGone=0\nprotocolViolation=0\nreadersJoined=1\n')],
    'huge data chunk': () => [H, S(), encodeFrame('O', Buffer.alloc(16385, 1))],
  };
  for (const [label, make] of Object.entries(bad)) {
    it(`violation: ${label}`, () => {
      const { d, seen } = mkDecoder();
      d.feed(Buffer.concat(make()));
      assert.equal(d.ev.protocol, 'VIOLATION', label);
      assert.ok(seen.violations.length >= 1);
      assert.equal(d.ev.knownTreeTerminatedAndChecked, false);
      if (label !== 'duplicate terminal frame' && label !== 'data after terminal') assert.deepEqual(seen.terminal, [], 'no terminal success accepted');
    });
  }
  it('too many control frames is a violation', () => {
    const { d } = mkDecoder(); d.feed(H);
    d.feed(Buffer.concat(Array.from({ length: 1100 }, () => T('H', 'digestPrecheck=1\nshareMode=read-only\n'))));
    assert.equal(d.ev.protocol, 'VIOLATION');
  });
  it('EOF mid-frame and EOF without a terminal frame are classified, never success', () => {
    const a = mkDecoder(); a.d.feed(Buffer.concat([H, S()]).subarray(0, 30)); a.d.endOfStream(); assert.equal(a.d.ev.protocol, 'TRUNCATED');
    const b = mkDecoder(); b.d.feed(Buffer.concat([H, S(), X])); b.d.endOfStream(); assert.equal(b.d.ev.protocol, 'NO_TERMINAL_FRAME'); assert.equal(b.d.ev.knownTreeTerminatedAndChecked, false);
  });
});

describe('SW-046 static integration: nothing in production code reaches the new backend', () => {
  it('no daemon bootstrap, HTTP, C03, C04, C05, contracts or extension file references the host, supervisor or helper', () => {
    const roots = ['apps/daemon/src/bootstrap', 'apps/daemon/src/transports', 'apps/daemon/src/projects', 'apps/daemon/src/runs', 'apps/daemon/src/plugins', 'apps/extension/src', 'packages/contracts/src'];
    const hits = [];
    const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else if (/\.(ts|mjs|js|json)$/.test(e.name)) { const t = readFileSync(p, 'utf8'); if (/windowsJobSupervisor|supervisorMain|buildSupervisor|boundedProcessHost/.test(t)) hits.push(p.slice(ROOT.length + 1)); } } };
    for (const r of roots) if (existsSync(join(ROOT, r))) walk(join(ROOT, r));
    // SW-051: the one selected C06 driver is the single authorized consumer; bootstrap, HTTP, C03, C05, contracts and extension still are not.
    const DRIVER = join('apps', 'daemon', 'src', 'plugins', 'drivers', 'finiteCliDriver.ts');
    const GENERIC = join('apps','daemon','src','plugins','drivers','genericFiniteCommandDriver.ts');
    const QUALIFICATION = join('apps','daemon','src','plugins','registry','installedCliQualification.ts');
    assert.deepEqual(hits.filter((h) => !h.includes('verifiedCapabilityRegistry') && ![DRIVER,GENERIC,QUALIFICATION].includes(h)), [], 'only explicitly reviewed C06 consumers and pure qualification filename metadata may mention a runtime name; C05 still cannot');
    const qualification=readFileSync(join(ROOT,QUALIFICATION),'utf8');
    assert.ok(!/child_process|\bspawn\(|execFile|\bfork\(|createBoundedProcessHost\(/.test(qualification),'qualification metadata has no process capability');
    assert.ok(!/from ['"][^'"]*runtime\//.test(qualification),'qualification metadata imports no runtime implementation');
    const generic=readFileSync(join(ROOT,GENERIC),'utf8').replace(/\/\*[\s\S]*?\*\//g,'').replace(/\/\/.*$/gm,'');
    assert.ok(!/child_process|\bspawn\(|execFile|\bfork\(/.test(generic),'generic adapter also has no plain-spawn fallback');
    assert.match(generic,/if\(o\.supervisor\.executionIdentity!=='CALLER_TOKEN'\)throw new Error\('GENERIC_PROFILE_IDENTITY_MISMATCH'\)/);
    assert.equal((generic.match(/createBoundedProcessHost\(\{/g)??[]).length,1);assert.match(generic,/supervisor:o\.supervisor/);
    const driver = readFileSync(join(ROOT, DRIVER), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.ok(!/child_process|\bspawn\(|execFile|\bfork\(/.test(driver), 'the driver has no process capability of its own (no plain-spawn fallback)');
    assert.match(driver, /supervisor\.executionIdentity !== 'RESTRICTED_LOW_INTEGRITY'\) \{\s*throw new DriverError\('DRIVER_CONFIG_INVALID'\)/, 'the driver refuses any supervisor that is not the restricted identity');
    assert.equal((driver.match(/createBoundedProcessHost\(\{/g) ?? []).length, 1, 'one host construction');
    assert.match(driver, /createBoundedProcessHost\(\{[^}]*?\n\s*supervisor,/, 'the host is always constructed with the supervisor');
  });
  it('the adapter and helper import no daemon module, and the host selects the backend only from constructor config', () => {
    const adapter = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'windows', 'windowsJobSupervisor.ts'), 'utf8');
    const identityTypes=/^(?:import|export) type \{ ExecutionIdentity \} from '@my-centcom\/contracts';\r?$/gm;
    assert.equal([...adapter.matchAll(identityTypes)].length,2,'only the canonical erased identity import/re-export is added');
    const imports = [...adapter.replace(identityTypes,'').matchAll(/from '([^']+)'/g)].map((m) => m[1]);
    assert.deepEqual(imports.filter((i) => !i.startsWith('node:')), []);
    const compiledAdapter=readFileSync(join(ROOT,'apps/daemon/dist/runtime/windows/windowsJobSupervisor.js'),'utf8');
    assert.ok(!compiledAdapter.includes('@my-centcom/contracts'),'identity vocabulary adds no runtime dependency');
    assert.deepEqual([...compiledAdapter.matchAll(/from ['"]([^'"]+)['"]/g)].map(m=>m[1]).filter(i=>!i.startsWith('node:')),[]);
    const host = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'boundedProcessHost.ts'), 'utf8');
    assert.ok(!/request\.supervisor|process\.env\.[A-Z_]*SUPERVIS/i.test(host));
    const cs = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'windows', 'supervisorMain.cs'), 'utf8');
    assert.ok(!/Socket|TcpListener|HttpListener|cmd\.exe|powershell|ShellExecute|GetEnvironmentVariable|SearchPath/i.test(cs.replace(/\/\/.*$/gm, '')), 'no network, shell, PATH search or ambient environment use');
    const adapterCode = adapter.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    const csCode = cs.replace(/\/\/.*$/gm, '');
    const hostCode = host.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.ok(!/OS_ENFORCED/.test(adapterCode + csCode + hostCode), 'no OS_ENFORCED claim in executable code');
    // SW-051 (replaces the SW-046 "no CreateRestrictedToken anywhere" oracle, which predates the authorized SW-050 identity):
    // token creation is allowed ONLY inside the helper's fixed native policy class Ident, never in TypeScript or the request path.
    const TOKEN_APIS = /CreateRestrictedToken|SetTokenInformation|DuplicateToken(Ex)?|LogonUser|CreateProcessWithToken|ImpersonateLoggedOnUser|AdjustTokenPrivileges/;
    assert.ok(!TOKEN_APIS.test(adapterCode), 'the TypeScript adapter never creates or alters tokens');
    assert.ok(!TOKEN_APIS.test(hostCode) && !/RESTRICTED_LOW_INTEGRITY|executionIdentity/.test(hostCode), 'the host has no token API and no identity field; identity is a trusted supervisor property only');
    assert.ok(!/LogonUser|DuplicateToken|CreateProcessWithToken|ImpersonateLoggedOnUser|AdjustTokenPrivileges/.test(csCode), 'the helper never obtains another identity or re-enables privileges');
    const identStart = csCode.indexOf('internal static class Ident');
    assert.ok(identStart > 0, 'the fixed identity policy class exists');
    const open = csCode.indexOf('{', identStart);
    let depth = 0, identEnd = -1;
    for (let i = open; i < csCode.length; i++) { if (csCode[i] === '{') depth++; else if (csCode[i] === '}' && --depth === 0) { identEnd = i; break; } }
    assert.ok(identEnd > open, 'the Ident class span is well formed');
    const ident = csCode.slice(identStart, identEnd + 1);
    const outsideIdent = csCode.slice(0, identStart) + csCode.slice(identEnd + 1);
    assert.ok(!/CreateRestrictedToken|SetTokenInformation/.test(outsideIdent), 'restricted-token creation and token mutation exist only inside the fixed Ident policy class');
    assert.equal([...ident.matchAll(/\bCreateRestrictedToken\(/g)].length, 2, 'exactly one CreateRestrictedToken declaration and one call');
    assert.match(ident, /OpenProcessToken\(GetCurrentProcess\(\)/, 'the restricted token derives only from the caller\'s own token');
    assert.match(ident, /RestrictingSids = \{ "S-1-5-12", "S-1-5-32-545", "S-1-1-0", "S-1-5-11", "S-1-5-4" \}/, 'the restricting SID set is a fixed constant');
    assert.match(ident, /const string LowIntegrity = "S-1-16-4096"/, 'the integrity level is a fixed constant');
    assert.ok(!/\bcatch\b/.test(ident), 'the policy class never swallows a token failure');
    assert.match(ident, /Verify\(tok\);[^]*?return tok;/, 'a created token is verified before it is returned');
    // Untrusted request input can only SELECT the one named identity; nothing can request an unrestricted token or a downgrade.
    assert.equal([...csCode.matchAll(/\.Restricted = true/g)].length, 1, 'restricted mode is set at exactly one place');
    assert.match(csCode, /case 6:\s*if \(r\.Restricted\) throw new Fail\("REQUEST_INVALID", 0\);\s*if \(Clean\(v, 64\) != "RESTRICTED_LOW_INTEGRITY"\) throw new Fail\("REQUEST_INVALID", 0\);\s*r\.Restricted = true;/, 'tag 6 accepts only the fixed identity name, once');
    assert.ok(!/\.Restricted = false/.test(csCode), 'nothing can clear restricted mode once selected');
    // No caller-token fallback once restricted: the token comes from Ident, the as-user call is used, and the CHILD token is re-verified before 'I'/'S'.
    assert.match(csCode, /if \(req\.Restricted\)\s*\{[^]*?rtok = Ident\.CreateVerified\(/, 'restricted launches obtain the token only from Ident');
    assert.match(csCode, /rtok == IntPtr\.Zero\s*\?\s*W\.CreateProcessW\([^]*?:\s*W\.CreateProcessAsUserW\(rtok,/, 'a nonzero restricted token always uses CreateProcessAsUserW');
    assert.match(csCode, /if \(req\.Restricted\)\s*\{[^{}]*?Ident\.OpenToken\(hProc, out ct\)\) throw new Fail\("TOKEN_VERIFY_FAILED"[^]*?Ident\.Verify\(ct\);[^]*?SendText\(\(byte\)'I'/, 'the child\'s own token is verified before the identity frame');
    // The adapter selects the identity only from trusted constructor config and refuses to accept a start without the verified identity report.
    assert.match(adapterCode, /config\.executionIdentity === undefined \? 'CALLER_TOKEN' : config\.executionIdentity/, 'identity default is the SW-046 caller token, chosen only by constructor config');
    assert.match(adapterCode, /if \(identity === 'RESTRICTED_LOW_INTEGRITY'\) parts\.push\(field\(6, identity\)\)/, 'tag 6 is encoded only from the trusted identity');
    assert.ok(!/spec\.(identity|executionIdentity|token|integrity)/.test(adapterCode), 'no launch-spec field can carry an identity');
    assert.match(adapterCode, /this\.expectedIdentity === 'RESTRICTED_LOW_INTEGRITY' && !this\.sawI\) throw new Violation/, 'restricted mode refuses a start without the verified identity frame');
  });
});
