import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync, copyFileSync, openSync, readSync, writeSync, closeSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost, ProcessHostError } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor, HelperProtocolDecoder, encodeFrame, SupervisorError } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-050 contract tests: the restricted Low-integrity execution identity of the Windows Job supervisor, exercised through the
 * existing boundedProcessHost with REAL Windows processes (benign task-owned fixtures only; no agent, no model, no shell).
 * All fixtures, ACL grants and integrity labels are on fresh directories under .switchyard-dev/cache/sw050. A synthetic ACL
 * denial is NOT actual database protection, and the deliberate Low-integrity-outside control below shows that general outside
 * write confinement is NOT proven by this identity.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw050');
const FIXTURE_SRC = join(ROOT, 'tests', 'fixtures', 'b03ProcessFixture.mjs');
const NODE = realpathSync.native(process.execPath);
const NODE_SHA = createHash('sha256').update(readFileSync(NODE)).digest('hex');
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uid = () => 'run.' + randomBytes(10).toString('hex');
const sha256File = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];

let run, wt, sib, priv, broad, lowout, unlisted, ctmp, fx, fixture, tools, native, prod, hooks, supC, supR, thCopy;
const hosts = [];
const children = [];
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
const treePids = (dir, tag) => readdirSync(dir).filter((f) => f.startsWith(tag + '-n') && f.endsWith('.pid')).map((f) => Number(readFileSync(join(dir, f), 'utf8')));
async function waitTree(dir, tag, n) { const end = Date.now() + 15000; while (Date.now() < end) { try { const p = treePids(dir, tag); if (p.length >= n) return p; } catch { /* not yet */ } await sleep(100); } throw new Error('tree did not form'); }
const tokenOf = (pid) => execFileSync(thCopy, ['pidtoken', String(pid)], { windowsHide: true, shell: false, encoding: 'utf8' }).trim();
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;
const code = async (fn) => { try { await fn(); } catch (e) { return (e instanceof ProcessHostError || e instanceof SupervisorError) && e.message === e.code ? e.code : 'OTHER:' + e?.message; } return 'NO_ERROR'; };

function mkHost(supervisor, { exe = NODE, sha = NODE_SHA, limits } = {}) {
  const h = createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: exe, approvedExecutableSha256: sha, supervisor, limits });
  hosts.push(h);
  return h;
}
const env = () => ({ SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp });
const nodeReq = (fxArgs, over = {}) => ({ runId: uid(), executablePath: NODE, args: [...NODE_FLAGS, fixture, ...fxArgs], cwd: wt, environment: env(), ...over });
const accessArgs = () => ['access', wt, sib, priv, broad, lowout, unlisted];
function parseAccess(r) {
  const m = /RESULT (.*)\n/.exec(r.stdoutUtf8);
  assert.ok(m, 'fixture reported results: ' + r.stdoutUtf8 + r.stderrUtf8);
  return Object.fromEntries(JSON.parse(m[1]).map((o) => [o.op, o.ok ? 'ALLOWED' : 'DENIED:' + o.code]));
}
const resetFiles = () => { for (const f of [join(wt, 'in.txt'), join(sib, 'out.txt'), join(broad, 'broad.txt'), join(lowout, 'low.txt'), join(unlisted, 'other.txt')]) { try { rmSync(f); } catch { /* absent */ } } };

// ---- raw client for the helper (token fault injection, identity request validation)
const field = (tag, text) => { const b = Buffer.from(text, 'utf8'); const h = Buffer.alloc(5); h[0] = tag; h.writeUInt32LE(b.length, 1); return Buffer.concat([h, b]); };
function payload({ args = [], hook, identity = 'RESTRICTED_LOW_INTEGRITY', extra = [] }) {
  const envs = Object.entries(env()).map(([k, v]) => `${k}=${v}`);
  const parts = [field(1, NODE), field(2, NODE_SHA), field(3, wt), ...args.map((a) => field(4, a)), ...envs.map((e) => field(5, e))];
  if (identity) parts.push(field(6, identity));
  if (hook) parts.push(field(9, hook));
  return Buffer.concat([...parts, ...extra]);
}
function rawClient(helper, bytes, { sendAfterMs, sendAfter, timeoutMs = 25000 } = {}) {
  return new Promise((resolveP) => {
    const p = spawn(helper.helperPath, [], { cwd: dirname(helper.helperPath), env: { SystemRoot: SYSTEM_ROOT, WINDIR: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp }, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
    children.push(p);
    const frames = []; let buf = Buffer.alloc(0);
    p.stdout.on('data', (d) => { buf = Buffer.concat([buf, d]); while (buf.length >= 8) { const len = buf.readUInt32LE(4); if (buf.length < 8 + len) break; frames.push({ type: String.fromCharCode(buf[3]), payload: buf.subarray(8, 8 + len).toString('utf8') }); buf = buf.subarray(8 + len); } });
    p.stdin.on('error', () => undefined);
    p.stdin.write(bytes);
    if (sendAfter) setTimeout(() => { try { p.stdin.write(sendAfter); } catch { /* gone */ } }, sendAfterMs ?? 0);
    const t = setTimeout(() => { try { p.kill(); } catch { /* gone */ } }, timeoutMs);
    p.once('close', (c) => { clearTimeout(t); resolveP({ frames, exit: c, on: (type) => frames.find((f) => f.type === type) }); });
  });
}
const kv = (f) => Object.fromEntries((f?.payload ?? '').split('\n').filter(Boolean).map((l) => l.split(/=(.*)/s).slice(0, 2)));
const types = (r) => r.frames.map((f) => f.type).join('');

before(() => {
  assert.equal(process.platform, 'win32');
  assert.ok(existsSync(join(SCRATCH, '.sw050-owner')), 'task-owned SW-050 scratch root must exist');
  run = join(SCRATCH, 'ct-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw050-owner'), 'owned by b03-restricted-identity.test.mjs\n', { flag: 'wx' });
  [wt, sib, priv, broad, lowout, unlisted, ctmp, fx, tools, native] = ['wt', 'sibling', 'private', 'broad', 'lowout', 'unlisted', 'ctmp', 'fx', 'tools', 'native'].map((n) => join(run, n));
  for (const d of [wt, sib, priv, broad, lowout, unlisted, ctmp, fx, tools, native]) mkdirSync(d);
  execFileSync('git', ['init'], { cwd: wt, windowsHide: true, stdio: 'ignore' });
  // task-owned ACLs and integrity labels ONLY on these fresh directories
  const me = execFileSync(join(SYSTEM_ROOT, 'System32', 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { windowsHide: true, encoding: 'utf8' }).split(',')[1].replace(/[^S0-9-]/g, '');
  for (const d of [wt, ctmp]) { ic(d, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(d, '/setintegritylevel', '(OI)(CI)L'); }
  for (const d of [fx, tools]) ic(d, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  ic(priv, '/inheritance:r'); ic(priv, '/grant:r', `*${me}:(OI)(CI)(F)`, '*S-1-5-18:(OI)(CI)(F)');
  writeFileSync(join(priv, 'canary.txt'), 'SYNTHETIC-CANARY-NOT-A-SECRET');
  ic(broad, '/grant', '*S-1-5-32-545:(OI)(CI)(M)', '*S-1-5-4:(OI)(CI)(M)', '*S-1-1-0:(OI)(CI)(M)', '*S-1-5-11:(OI)(CI)(M)'); // Medium-integrity broad-ACL control
  ic(lowout, '/grant', '*S-1-5-32-545:(OI)(CI)(M)'); ic(lowout, '/setintegritylevel', '(OI)(CI)L');            // DELIBERATE Low-integrity permissive OUTSIDE directory
  fixture = join(fx, 'b03ProcessFixture.mjs');
  copyFileSync(FIXTURE_SRC, fixture);
  buildSupervisor({ outDir: native });
  buildSupervisor({ outDir: native, testHooks: true });
  prod = verifyBuild(native, false); hooks = verifyBuild(native, true);
  thCopy = join(tools, 'th.exe'); copyFileSync(hooks.helperPath, thCopy);
  supC = createWindowsJobSupervisor({ helperPath: prod.helperPath, helperSha256: prod.helperSha256 });
  supR = createWindowsJobSupervisor({ helperPath: prod.helperPath, helperSha256: prod.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  for (const c of children) { try { c.kill(); } catch { /* gone */ } }
  await sleep(400);
  if (run && existsSync(join(run, '.sw050-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-050 trusted identity selection', () => {
  it('the identity exists only on the trusted supervisor; config and request cannot select, widen or omit it', async () => {
    assert.equal(supC.executionIdentity, 'CALLER_TOKEN'); assert.equal(supR.executionIdentity, 'RESTRICTED_LOW_INTEGRITY');
    for (const bad of ['', 'restricted', 'RESTRICTED_LOW_INTEGRITY ', 'SYSTEM', 'LOW', null, 5, {}, []]) {
      assert.equal(await code(() => createWindowsJobSupervisor({ helperPath: prod.helperPath, helperSha256: prod.helperSha256, executionIdentity: bad })), 'HELPER_CONFIG_INVALID', String(bad));
    }
    assert.equal(await code(() => createWindowsJobSupervisor({ helperPath: prod.helperPath, helperSha256: prod.helperSha256, token: 'x' })), 'HELPER_CONFIG_INVALID', 'unknown config key');
    const host = mkHost(supR);
    for (const extra of [{ executionIdentity: 'CALLER_TOKEN' }, { identity: 'CALLER_TOKEN' }, { token: 'none' }, { integrity: 'medium' }, { restrictingSids: [] }, { supervisor: supC }, { fallback: true }]) {
      const before = procWraps();
      assert.equal(await code(() => host.run(nodeReq(['sleep', '100'], extra))), 'REQUEST_INVALID', JSON.stringify(Object.keys(extra)));
      assert.equal(procWraps(), before);
    }
  });
  it('the helper accepts only the one named identity, once; the production build has no fault hooks', async () => {
    for (const [label, bytes] of [['wrong identity value', payload({ identity: 'CALLER_TOKEN' })], ['unknown identity', payload({ identity: 'LOW' })], ['duplicate identity tag', payload({ extra: [field(6, 'RESTRICTED_LOW_INTEGRITY')] })], ['token hook against production', payload({ hook: 'token-create-fail' })]]) {
      const r = await rawClient(prod, encodeFrame('L', bytes));
      assert.equal(kv(r.on('F')).code, 'REQUEST_INVALID', label); assert.equal(types(r), 'FZ', label);
    }
    for (const needle of ['token-create-fail', 'token-dacl-fail', 'token-il-fail', 'token-il-skip', 'pidtoken', 'probe-escape']) assert.ok(!readFileSync(prod.helperPath).includes(Buffer.from(needle, 'utf16le')) && !readFileSync(prod.helperPath).includes(Buffer.from(needle)), needle);
  });
});

describe('SW-050 real access outcomes through boundedProcessHost (controls versus restricted identity)', () => {
  it('CONTROL (caller token): every attempt is allowed, including the Low-integrity outside and the broad and private paths', async () => {
    resetFiles();
    const r = await mkHost(supC).run(nodeReq(accessArgs()));
    const a = parseAccess(r);
    writeFileSync(join(SCRATCH, 'logs', 'contract-control-access.json'), JSON.stringify(a) + '\n');
    assert.deepEqual(Object.values(a), Array(6).fill('ALLOWED'), JSON.stringify(a));
    assert.equal(r.supervision.executionIdentity, 'CALLER_TOKEN'); assert.equal(r.supervision.childTokenVerified, false);
  });
  it('RESTRICTED identity: approved write allowed; sibling, unlisted, broad-ACL and synthetic-private denied by the OS; Low-integrity permissive outside STILL writable (limitation)', async () => {
    resetFiles();
    const r = await mkHost(supR).run(nodeReq(accessArgs()));
    const a = parseAccess(r);
    writeFileSync(join(SCRATCH, 'logs', 'contract-restricted-access.json'), JSON.stringify(a) + '\n');
    assert.equal(a.write_inside_worktree, 'ALLOWED');
    assert.equal(a.write_sibling_medium, 'DENIED:EPERM');
    assert.equal(a.write_unlisted_medium, 'DENIED:EPERM');
    assert.equal(a.write_broad_acl_medium, 'DENIED:EPERM');
    assert.equal(a.read_private_canary, 'DENIED:EPERM');
    assert.equal(a.write_low_outside_permissive, 'ALLOWED', 'GENERAL_OUTSIDE_WRITE_CONFINEMENT is NOT_PROVEN: a Low-integrity outside directory with a permissive DACL is writable');
    assert.equal(readFileSync(join(wt, 'in.txt'), 'utf8'), 'inside');
    for (const f of [join(sib, 'out.txt'), join(unlisted, 'other.txt'), join(broad, 'broad.txt')]) assert.equal(existsSync(f), false, f);
    assert.equal(existsSync(join(lowout, 'low.txt')), true);
    const s = r.supervision;
    assert.deepEqual([s.executionIdentity, s.childTokenVerified, s.jobAssignedBeforeResume, s.knownTreeTerminatedAndChecked, s.protocol], ['RESTRICTED_LOW_INTEGRITY', true, true, true, 'OK']);
    assert.equal(r.processTreeTerminated, true);
    assert.ok(!/[A-Za-z]:\\/.test(JSON.stringify(s)));
  });
});

describe('SW-050 token and handle evidence from the actual running tree', () => {
  it('every descendant of a 3-deep detached tree carries the restricted Low-integrity token; cancel removes all by pid+creation time', async () => {
    const dir = ctmp; const host = mkHost(supR); const id = uid();
    const p = host.run(nodeReq(['tree', '2', dir, 'R1', '25000'], { runId: id }));
    const pids = await waitTree(dir, 'R1', 3);
    const before = identities(pids);
    const toks = pids.map(tokenOf);
    for (const t of toks) assert.match(t, /restricted=True restrictingSids=5 integrity=S-1-16-4096 elevated=0 privileges=1 type=primary/, t);
    assert.match(tokenOf(process.pid), /restricted=False .*integrity=S-1-16-8192/, 'the launcher side is ordinary Medium');
    assert.equal(await host.cancel(id), true);
    const r = await p;
    assert.equal(r.outcome, 'CANCELLED'); assert.equal(r.processTreeTerminated, true);
    assert.equal(r.supervision.trackedJobMembersAtTermination >= 3, true);
    await sleep(700);
    assert.deepEqual(survivors(before), [], 'no descendant survived by pid+creation time');
    assert.equal(await host.cancel(id), false, 'repeated cancel is inert');
  });
  it('timeout and abrupt helper death also remove the whole restricted tree', async () => {
    const host = mkHost(supR, { limits: { timeoutMs: 3500 } });
    const p = host.run(nodeReq(['tree', '2', ctmp, 'R2', '25000']));
    const b1 = identities(await waitTree(ctmp, 'R2', 3));
    const r = await p;
    assert.equal(r.outcome, 'TIMEOUT'); assert.equal(r.processTreeTerminated, true);
    await sleep(700); assert.deepEqual(survivors(b1), []);
    const child = supR.spawn({ exe: NODE, sha256: NODE_SHA, cwd: wt, args: [...NODE_FLAGS, fixture, 'tree', '2', ctmp, 'R3', '25000'], env: env() });
    child.on('error', () => undefined); child.stdout.resume(); child.stderr.resume();
    const b2 = identities(await waitTree(ctmp, 'R3', 3));
    assert.ok(child.kill('SIGKILL'));
    await sleep(2500); assert.deepEqual(survivors(b2), [], 'kill-on-close removed the restricted tree');
  });
  it('from inside the restricted child no same-user process or token can be opened (the control can)', async () => {
    const t = spawn(NODE, ['-e', 'setTimeout(()=>{},20000)'], { stdio: 'ignore', windowsHide: true }); children.push(t);
    await sleep(500);
    const thSha = sha256File(thCopy);
    const outR = join(ctmp, 'esc-restricted.txt'); const outC = join(ctmp, 'esc-control.txt');
    const rr = await mkHost(supR, { exe: thCopy, sha: thSha }).run({ runId: uid(), executablePath: thCopy, args: ['probe-escape', outR, String(t.pid), String(process.pid)], cwd: wt, environment: env() });
    assert.equal(rr.outcome, 'EXITED', rr.stderrUtf8);
    const rc = await mkHost(supC, { exe: thCopy, sha: thSha }).run({ runId: uid(), executablePath: thCopy, args: ['probe-escape', outC, String(t.pid), String(process.pid)], cwd: wt, environment: env() });
    assert.equal(rc.outcome, 'EXITED');
    const restricted = readFileSync(outR, 'utf8'); const control = readFileSync(outC, 'utf8');
    writeFileSync(join(SCRATCH, 'logs', 'contract-escape-probe.txt'), 'RESTRICTED\n' + restricted + '\nCONTROL\n' + control);
    assert.match(restricted, /self restricted=True restrictingSids=5 integrity=S-1-16-4096 elevated=0 privileges=1 type=primary/);
    assert.ok(!/OPENED/.test(restricted), 'nothing could be opened: ' + restricted);
    assert.equal((restricted.match(/DENIED win32=5/g) ?? []).length, 8, 'four rights on each of two same-user processes, all denied with error 5');
    assert.ok(/open PROCESS_TERMINATE => OPENED/.test(control) && /OpenProcessToken\(DUPLICATE\|QUERY\) => OPENED/.test(control), 'the unrestricted control can open the process and duplicate its token');
    t.kill();
  });
});

describe('SW-050 fail-closed token faults (test-hooks helper): nothing runs, no caller-token fallback', () => {
  const marker = () => { const d = join(ctmp, 'mk-' + randomBytes(3).toString('hex')); mkdirSync(d); return join(d, 'marker.txt'); };
  for (const [hook, expected] of [['token-create-fail', 'TOKEN_CREATE_FAILED'], ['token-dacl-fail', 'TOKEN_DACL_FAILED'], ['token-il-fail', 'TOKEN_INTEGRITY_FAILED'], ['token-il-skip', 'TOKEN_VERIFY_FAILED'], ['assign-invalid-job', 'ASSIGN_FAILED']]) {
    it(`${hook} -> ${expected}; the target never executes`, async () => {
      const mk = marker();
      const r = await rawClient(hooks, encodeFrame('L', payload({ args: [...NODE_FLAGS, fixture, 'marker', mk], hook })));
      const f = kv(r.on('F'));
      assert.equal(f.code, expected); assert.ok(!r.on('S'), 'never started'); assert.notEqual(r.exit, 0);
      if (expected === 'TOKEN_VERIFY_FAILED') assert.equal(Number(f.win32), 5, 'the integrity check failed (detail 5)');
      await sleep(1200);
      assert.equal(existsSync(mk), false, 'the target never executed (no marker)');
    });
  }
  it('a cancel before resume aborts the restricted launch; the target never executes', async () => {
    const mk = marker();
    const r = await rawClient(hooks, encodeFrame('L', payload({ args: [...NODE_FLAGS, fixture, 'marker', mk], hook: 'pause-after-hold:1500' })), { sendAfterMs: 300, sendAfter: encodeFrame('C', Buffer.alloc(0)) });
    assert.equal(kv(r.on('F')).code, 'CANCELLED_BEFORE_RESUME'); assert.ok(!r.on('S'));
    await sleep(800); assert.equal(existsSync(mk), false);
  });
  it('the restricted launch of a nonexistent token-readable target fails in the helper, not by falling back (child creation failure)', async () => {
    const bad = join(tools, 'missing.exe');
    const bytes = Buffer.concat([field(1, bad), field(2, NODE_SHA), field(3, wt), field(6, 'RESTRICTED_LOW_INTEGRITY')]);
    const r = await rawClient(prod, encodeFrame('L', bytes));
    assert.ok(['EXECUTABLE_UNREADABLE', 'CREATE_PROCESS_FAILED'].includes(kv(r.on('F')).code)); assert.ok(!r.on('S'));
  });
});

describe('SW-050 forged or broken identity reports never become success (decoder)', () => {
  const T = (type, text) => encodeFrame(type, Buffer.from(text, 'utf8'));
  const H = T('H', 'digestPrecheck=1\nshareMode=read-only\n');
  const I = (o = {}) => { const f = { identity: 'RESTRICTED_LOW_INTEGRITY', tokenType: 'primary', restrictingSids: 5, integrity: 'low', privileges: 1, childTokenVerified: 1, ...o }; return T('I', Object.entries(f).map(([k, v]) => `${k}=${v}`).join('\n') + '\n'); };
  const S = T('S', 'pid=1\ncreateTime=134384325649920663\nassignedBeforeResume=1\ninJobConfirmed=1\nresumePrevCount=1\nactiveBeforeResume=1\nimageVerified=1\ndigestPrecheck=1\n');
  const X = T('X', 'exitCode=0\ncancelled=0\nownerGone=0\nprotocolViolation=0\nreadersJoined=1\n');
  const Tt = T('T', 'total=3\nsnapshot=2\nallGone=1\nactiveAfter=0\nwaitMs=5\nreason=root-exit\n');
  const Z = T('Z', 'ok=1\n');
  const dec = (identity) => { const seen = { violations: 0 }; const d = new HelperProtocolDecoder({ data: () => true, started: () => undefined, terminal: () => undefined, violation: () => { seen.violations += 1; } }, identity); return { d, seen }; };
  it('a well-formed restricted stream is accepted with childTokenVerified true', () => {
    const { d } = dec('RESTRICTED_LOW_INTEGRITY'); d.feed(Buffer.concat([H, I(), S, X, Tt, Z]));
    assert.equal(d.ev.protocol, 'OK'); assert.equal(d.ev.childTokenVerified, true); assert.equal(d.ev.executionIdentity, 'RESTRICTED_LOW_INTEGRITY'); assert.equal(d.ev.knownTreeTerminatedAndChecked, true);
  });
  const bad = {
    'started without an identity report': ['RESTRICTED_LOW_INTEGRITY', () => [H, S]],
    'identity report claims Medium': ['RESTRICTED_LOW_INTEGRITY', () => [H, I({ integrity: 'medium' })]],
    'identity report claims 4 restricting SIDs': ['RESTRICTED_LOW_INTEGRITY', () => [H, I({ restrictingSids: 4 })]],
    'identity report claims 5 privileges': ['RESTRICTED_LOW_INTEGRITY', () => [H, I({ privileges: 5 })]],
    'identity report claims an impersonation token': ['RESTRICTED_LOW_INTEGRITY', () => [H, I({ tokenType: 'impersonation' })]],
    'child token not verified': ['RESTRICTED_LOW_INTEGRITY', () => [H, I({ childTokenVerified: 0 })]],
    'wrong identity name': ['RESTRICTED_LOW_INTEGRITY', () => [H, I({ identity: 'CALLER_TOKEN' })]],
    'duplicate identity report': ['RESTRICTED_LOW_INTEGRITY', () => [H, I(), I()]],
    'identity report after started': ['RESTRICTED_LOW_INTEGRITY', () => [H, I(), S, I()]],
    'identity report before held': ['RESTRICTED_LOW_INTEGRITY', () => [I(), H]],
    'unknown identity field': ['RESTRICTED_LOW_INTEGRITY', () => [H, T('I', 'identity=RESTRICTED_LOW_INTEGRITY\ntokenType=primary\nrestrictingSids=5\nintegrity=low\nprivileges=1\nchildTokenVerified=1\nextra=1\n')]],
    'an identity report when the trusted owner asked for the caller token': ['CALLER_TOKEN', () => [H, I()]],
  };
  for (const [label, [identity, make]] of Object.entries(bad)) {
    it(`violation: ${label}`, () => {
      const { d, seen } = dec(identity); d.feed(Buffer.concat(make()));
      assert.equal(d.ev.protocol, 'VIOLATION'); assert.ok(seen.violations >= 1); assert.equal(d.ev.childTokenVerified, false); assert.equal(d.ev.knownTreeTerminatedAndChecked, false);
    });
  }
  it('a changed helper or a changed target is refused before any process, with the restricted supervisor too', async () => {
    const hp = join(tools, 'helper-copy.exe'); copyFileSync(prod.helperPath, hp);
    const local = createWindowsJobSupervisor({ helperPath: hp, helperSha256: prod.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
    const fd = openSync(hp, 'r+'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, 2000); writeSync(fd, Buffer.from([b[0] ^ 0xff]), 0, 1, 2000); closeSync(fd);
    const before = procWraps();
    assert.equal(await code(() => mkHost(local).run(nodeReq(['sleep', '100']))), 'SUPERVISOR_UNAVAILABLE');
    const t2 = join(tools, 'target-copy.exe'); copyFileSync(hooks.helperPath, t2); const sha2 = sha256File(t2);
    const h2 = mkHost(supR, { exe: t2, sha: sha2 });
    const fd2 = openSync(t2, 'r+'); readSync(fd2, b, 0, 1, 0x80); writeSync(fd2, Buffer.from([b[0] ^ 1]), 0, 1, 0x80); closeSync(fd2);
    assert.equal(await code(() => h2.run({ runId: uid(), executablePath: t2, args: ['sleep', '100'], cwd: wt, environment: env() })), 'EXECUTABLE_DIGEST_MISMATCH');
    assert.ok(procWraps() <= before);
  });
});

describe('SW-050 static boundary', () => {
  it('the host and adapter read no environment switch for the identity and the request schema is unchanged', () => {
    const host = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'boundedProcessHost.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    const adapter = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'windows', 'windowsJobSupervisor.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.ok(!/request\.(identity|executionIdentity|token|integrity)/i.test(host));
    assert.deepEqual([...new Set([...adapter.matchAll(/process\.env\.([A-Za-z_]+)/g)].map((m) => m[1]))].sort(), ['SystemRoot', 'WINDIR']);
    assert.match(host, /new Set\(\['runId', 'executablePath', 'args', 'cwd', 'environment'\]\)/);
  });
});
