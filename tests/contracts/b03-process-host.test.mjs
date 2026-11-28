import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, symlinkSync, rmdirSync, readFileSync, copyFileSync, renameSync, statSync, openSync, readSync, writeSync, closeSync, futimesSync, truncateSync, appendFileSync, unlinkSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { createBoundedProcessHost, ProcessHostError, DEFAULT_PROCESS_HOST_LIMITS, MAX_PROCESS_HOST_TIMEOUT_MS } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';

/**
 * SW-041 B03-A contract tests for the C06 bounded process host, extended by SW-044 with the pre-launch executable
 * content check. Every spawned process is the task-owned benign fixture (tests/fixtures/b03ProcessFixture.mjs) run by
 * the already installed Node or by a task-owned COPY of it, inside a disposable Git worktree under
 * .switchyard-dev/cache/sw044. No agent, no model, no shell. Passing these tests proves the host's process MECHANISM
 * and a defense-in-depth content check only; it proves nothing about operating-system write confinement and does not
 * close the interval between the last check and process creation (TOCTOU_NOT_VERIFIED).
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw044');
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'b03ProcessFixture.mjs');
const EXE = realpathSync.native(process.execPath);
const sha256File = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const EXE_SHA = sha256File(EXE); // trusted digest of the pinned installed Node binary, read-only
const SYSTEM_ROOT = process.env.SystemRoot;

let run, repo, tmp;
const hosts = [];
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;
const uid = () => 'run.' + randomBytes(16).toString('hex');

function mk(limits) {
  const h = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, limits });
  hosts.push(h);
  return h;
}
const env = (over = {}) => ({ SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp, ...over });
const req = (args, over = {}) => ({ runId: uid(), executablePath: EXE, args: [FIXTURE, ...args], cwd: repo, environment: env(), ...over });
const code = async (fn) => { try { await fn(); } catch (e) { return e instanceof ProcessHostError && e.message === e.code ? e.code : 'OTHER:' + e?.message; } return 'NO_ERROR'; };
const rejectsBeforeSpawn = async (host, request, expected) => {
  const before = procWraps();
  assert.equal(await code(() => host.run(request)), expected);
  assert.equal(procWraps(), before, 'nothing was spawned');
};

before(() => {
  assert.ok(existsSync(join(SCRATCH, '.sw044-owner')), 'task-owned SW-044 scratch root must exist');
  run = join(SCRATCH, 'ct-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw044-owner'), 'owned by b03-process-host.test.mjs\n', { flag: 'wx' });
  repo = join(run, 'repo');
  tmp = join(run, 'tmp');
  mkdirSync(repo);
  mkdirSync(tmp);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  for (const j of ['junction-root', 'junction-cwd']) { try { rmdirSync(join(run, j)); } catch { /* absent */ } }
  if (run && existsSync(join(run, '.sw044-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-041 host construction: limits, approved root and pinned executable', () => {
  it('has the literal default limits and only accepts smaller positive integer overrides', async () => {
    assert.deepEqual({ ...DEFAULT_PROCESS_HOST_LIMITS }, { timeoutMs: 30000, maxStdoutBytes: 1048576, maxStderrBytes: 1048576, maxArgvBytes: 16384, maxArguments: 64 });
    const make = (limits) => () => createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, limits });
    // SW-052: the DEFAULT stays 30000 and a trusted constructor may raise the timeout only up to the 120000 ceiling (never above, never from a request).
    assert.equal(MAX_PROCESS_HOST_TIMEOUT_MS, 120000);
    for (const bad of [{ timeoutMs: 120001 }, { timeoutMs: 2 ** 31 }, { maxStdoutBytes: 1048577 }, { maxStderrBytes: 2 ** 30 }, { maxArgvBytes: 16385 }, { maxArguments: 65 },
      { timeoutMs: 0 }, { maxStdoutBytes: -1 }, { maxArguments: NaN }, { timeoutMs: Infinity }, { maxStdoutBytes: 1.5 }, { timeoutMs: '100' },
      { timeoutMs: null }, { unknownLimit: 1 }, [], null, 5]) {
      let c = 'NO_ERROR';
      try { make(bad)(); } catch (e) { c = e instanceof ProcessHostError ? e.code : 'OTHER'; }
      assert.equal(c, 'LIMITS_INVALID', JSON.stringify(bad));
    }
    make({ timeoutMs: 1, maxStdoutBytes: 1, maxStderrBytes: 1, maxArgvBytes: 1, maxArguments: 1 })();
    make({ timeoutMs: 30000, maxArguments: 64 })();
    make({ timeoutMs: 30001 })(); // SW-052: now legal, within the trusted ceiling
    make({ timeoutMs: 120000 })();
    make(undefined)();
  });

  it('rejects an unsafe approved root or executable: relative, missing, wrong kind, non-Git, UNC, traversal, junction', () => {
    const ctor = (root, exe) => { try { createBoundedProcessHost({ approvedProjectRoot: root, approvedExecutablePath: exe, approvedExecutableSha256: EXE_SHA }); return 'NO_ERROR'; } catch (e) { return e instanceof ProcessHostError ? e.code : 'OTHER'; } };
    const notGit = join(run, 'not-git');
    mkdirSync(notGit);
    writeFileSync(join(run, 'plain.txt'), 'x');
    symlinkSync(repo, join(run, 'junction-root'), 'junction');
    for (const root of ['relative\\repo', '', undefined, 5, join(run, 'missing'), join(run, 'plain.txt'), notGit, '\\\\server\\share\\repo', '\\\\?\\' + repo, repo + '\\sub\\..', join(run, 'junction-root')]) {
      assert.equal(ctor(root, EXE), 'CONFIG_INVALID', String(root));
    }
    for (const exe of ['node.exe', '', undefined, join(run, 'missing.exe'), repo, FIXTURE.replace(/\\/g, '/').replace(/^[A-Za-z]:/, '').slice(0, 5), '\\\\server\\share\\node.exe']) {
      assert.equal(ctor(repo, exe), 'CONFIG_INVALID', String(exe));
    }
    assert.equal(ctor(repo, EXE), 'NO_ERROR');
    assert.equal(ctor(undefined, EXE), 'CONFIG_INVALID');
  });
});

describe('SW-041 runId: shared RunIdSchema first, then the PRIVATE host-only rule', () => {
  it('accepts C05-shaped ids and other compatible ids; rejects everything else before any spawn', async () => {
    const host = mk();
    const good = ['run.' + randomBytes(16).toString('hex'), 'run.m03-' + randomUUID(), 'a', 'A1', 'run.a:b_c-1.2', 'z'.repeat(128)];
    for (const id of good) {
      const r = await host.run(req(['echo', '0', 'plain'], { runId: id }));
      assert.equal(r.runId, id);
      assert.equal(r.outcome, 'EXITED');
    }
    const bad = ['', ' ', '   ', 'run id', 'run\nid', 'run\tid', 'run\u0000id', '\u0007', ' lead', 'trail ', '.lead', '-lead', '_lead', ':lead', 'z'.repeat(129),
      'ré', 'run/1', 'run\\1', 'run..\\x', 'run$x', 'run;x', 123, 1.5, null, undefined, {}, [], true, Symbol('x'), 'run.\ud800'];
    for (const id of bad) await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { runId: id }), 'RUN_ID_INVALID');
    await rejectsBeforeSpawn(host, { ...req(['echo', '0', 'plain']), runId: undefined }, 'RUN_ID_INVALID');
    assert.equal(await code(() => host.cancel(5)), 'NO_ERROR');
    assert.equal(await host.cancel(5), false);
    assert.equal(await host.cancel(''), false);
  });

  it('rejects a duplicate runId after it has run once (an id is spent per launch attempt, no retry)', async () => {
    const host = mk();
    const id = uid();
    assert.equal((await host.run(req(['echo', '0', 'plain'], { runId: id }))).outcome, 'EXITED');
    await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { runId: id }), 'DUPLICATE_RUN_ID');
  });
});

describe('SW-041 request validation: executable, cwd, argv and environment fail closed before any spawn', () => {
  it('requires the exact pinned executable, absolute and canonical', async () => {
    const host = mk();
    for (const exe of [FIXTURE, 'node.exe', 'node', '', undefined, 5, repo, join(run, 'missing.exe'), '\\\\server\\share\\node.exe', EXE + '\\..\\node.exe', EXE.toUpperCase().replace(/\.EXE$/, '.exe') === EXE ? FIXTURE : FIXTURE]) {
      await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { executablePath: exe }), 'EXECUTABLE_MISMATCH');
    }
  });

  it('requires cwd to be exactly the approved root: nested, parent, sibling, relative, junction, missing and non-strings are refused', async () => {
    const host = mk();
    mkdirSync(join(repo, 'sub'));
    symlinkSync(repo, join(run, 'junction-cwd'), 'junction');
    for (const cwd of [join(repo, 'sub'), run, join(run, 'tmp'), ROOT, 'relative', '', undefined, 5, join(run, 'junction-cwd'), join(repo, 'nope'), repo + '\\.', repo + '\\sub\\..', '\\\\server\\share']) {
      await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { cwd }), 'CWD_NOT_APPROVED_ROOT');
    }
    const ok = await host.run(req(['echo', '0', 'cwd']));
    assert.equal(ok.stdoutUtf8.trim().toLowerCase(), repo.toLowerCase());
    assert.equal(existsSync(join(repo, 'sub', 'created-by-host')), false);
  });

  it('counts argv in UTF-8 bytes with separators and refuses controls, lone surrogates, non-strings and too many arguments', async () => {
    const host = mk({ maxArgvBytes: 64, maxArguments: 4 });
    const base = [FIXTURE, 'echo', '0', 'argv'];
    const withArgs = (args) => req([], { args });
    await rejectsBeforeSpawn(host, withArgs([...base, 'a']), 'ARGV_INVALID'); // 5 arguments > 4
    const tight = mk({ maxArgvBytes: 16, maxArguments: 4 });
    await rejectsBeforeSpawn(tight, withArgs(['€'.repeat(6)]), 'ARGV_INVALID'); // 18 bytes by UTF-8 plus one separator, but only 6 code units
    await rejectsBeforeSpawn(tight, withArgs(['x'.repeat(16)]), 'ARGV_INVALID'); // 16 + 1 separator
    const loose = mk();
    for (const args of [['a\u0000b'], ['a\nb'], ['a\u001bb'], ['a\ud800b'], ['\udc00'], [5], [null], ['ok', undefined], 'notarray', undefined, null]) {
      await rejectsBeforeSpawn(loose, withArgs(args), 'ARGV_INVALID');
    }
    await rejectsBeforeSpawn(loose, withArgs(Array.from({ length: 65 }, () => 'x')), 'ARGV_INVALID');
    const justFits = mk({ maxArgvBytes: 15, maxArguments: 1 });
    const r = await justFits.run(withArgs(['x'.repeat(14)])); // 14 + 1 separator = 15 bytes: allowed by the host (Node itself then fails to find that script)
    assert.equal(r.outcome, 'EXITED');
    assert.notEqual(r.exitCode, 0);
  });

  it('passes arguments to the child untouched: no shell interpretation of metacharacters, quotes, spaces or expansions', async () => {
    const host = mk();
    const nasty = ['&echo pwned', '"quoted"', 'a b', '%PATH%', '$(whoami)', '|x', '>out.txt', 'é€😀', "it's", '--flag=1'];
    const r = await host.run(req(['echo', '0', 'argv', ...nasty]));
    assert.equal(r.outcome, 'EXITED');
    assert.deepEqual(JSON.parse(r.stdoutUtf8), nasty);
    assert.equal(existsSync(join(repo, 'out.txt')), false);
  });

  it('builds a brand-new environment from a strict allowlist: nothing is inherited, unknown or duplicate keys are refused', async () => {
    const host = mk();
    process.env.OPENAI_API_KEY = 'canary-sw041-secret';
    process.env.SW041_PARENT_ONLY = '1';
    process.env.CLAUDE_CODE_TOKEN = 'canary-sw041-secret';
    process.env.CODEX_HOME = join(run, 'codex-home');
    try {
      const r = await host.run(req(['echo', '0', 'keys']));
      assert.equal(r.outcome, 'EXITED');
      const keys = JSON.parse(r.stdoutUtf8);
      // Observed on Windows 11 / Node 24: the OS or runtime adds user-profile locator variables and PATH to ANY child, even with an
      // explicit environment. The host cannot remove them (recorded as a finding). Nothing from the parent's own environment may appear.
      const OS_ADDED = ['HOMEDRIVE', 'HOMEPATH', 'LOGONSERVER', 'SYSTEMDRIVE', 'USERDOMAIN', 'USERNAME', 'USERPROFILE', 'WINDIR', 'PATH'];
      assert.deepEqual(keys.filter((k) => !['SYSTEMROOT', 'TEMP', 'TMP', ...OS_ADDED].includes(k)), [], 'no inherited or unknown key reached the child: ' + keys.join(','));
      assert.ok(keys.includes('SYSTEMROOT') && keys.includes('TEMP') && keys.includes('TMP'));
      assert.ok(!keys.some((k) => /CLAUDE|CODEX|OPENAI|ANTHROPIC|AWS|AZURE|GITHUB|^GH_|^NPM_|TOKEN|SECRET|API_KEY|SW041_PARENT_ONLY/.test(k)));
      assert.ok(!r.stdoutUtf8.includes('canary-sw041-secret') && !r.stderrUtf8.includes('canary-sw041-secret'));
      const withPath = await host.run(req(['echo', '0', 'keys'], { environment: env({ PATH: dirname(EXE) }) }));
      assert.equal(withPath.outcome, 'EXITED');
      const win = await host.run(req(['echo', '0', 'keys'], { environment: { windir: SYSTEM_ROOT, Temp: tmp } }));
      assert.equal(win.outcome, 'EXITED');
    } finally {
      delete process.env.OPENAI_API_KEY; delete process.env.CLAUDE_CODE_TOKEN; delete process.env.CODEX_HOME; delete process.env.SW041_PARENT_ONLY;
    }
    const bad = [
      env({ CLAUDE_CODE_TOKEN: 'x' }), env({ OPENAI_API_KEY: 'x' }), env({ ANTHROPIC_API_KEY: 'x' }), env({ CODEX_HOME: tmp }), env({ HOME: tmp }), env({ USERPROFILE: tmp }),
      env({ GITHUB_TOKEN: 'x' }), env({ AWS_SECRET_ACCESS_KEY: 'x' }), env({ NODE_OPTIONS: '--require x' }), env({ npm_config_cache: tmp }), env({ APPDATA: tmp }),
      { SystemRoot: SYSTEM_ROOT, TEMP: tmp, temp: tmp }, // duplicate with different casing
      { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp, PATH: dirname(EXE), Path: dirname(EXE) },
      env({ TEMP: join(run, 'missing') }), env({ TMP: join(run, 'plain.txt') }), env({ TEMP: 'relative' }), env({ TEMP: tmp + '\u0000' }), env({ TEMP: '' }), env({ TEMP: 5 }),
      env({ SystemRoot: join(run, 'tmp') }), env({ PATH: join(run, 'tmp') }), env({ PATH: dirname(EXE) + ';' + join(run, 'tmp') }), env({ PATH: '' }),
      null, undefined, 'x', [], [['TEMP', tmp]], Object.create({ TEMP: tmp }),
    ];
    for (const e of bad) await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { environment: e }), 'ENV_INVALID');
  });
});

describe('SW-041 normal runs, nonzero exit, spawn failure and byte limits', () => {
  it('reports exit codes, stdout and stderr, a frozen result, null signal and no tree claim', async () => {
    const host = mk();
    const r = await host.run(req(['echo', '0', 'plain']));
    assert.equal(r.outcome, 'EXITED');
    assert.equal(r.exitCode, 0);
    assert.equal(r.signal, null);
    assert.equal(r.stdoutUtf8, 'ECHO_OUT\n');
    assert.equal(r.stderrUtf8, 'ECHO_ERR\n');
    assert.equal(r.stdoutTruncated, false);
    assert.equal(r.stderrTruncated, false);
    assert.equal(r.processTreeTerminated, null);
    assert.equal(typeof r.durationMs, 'number');
    assert.ok(Object.isFrozen(r));
    const u = await host.run(req(['echo', '0', 'unicode']));
    assert.equal(u.stdoutUtf8, 'héllo € 😀\n');
    const nz = await host.run(req(['echo', '7', 'plain']));
    assert.equal(nz.outcome, 'EXITED');
    assert.equal(nz.exitCode, 7);
    const rejected = await host.run(req(['echo', '0', 'run-this-code']));
    assert.equal(rejected.exitCode, 64);
    assert.match(rejected.stderrUtf8, /FIXTURE_REJECTED/);
    const unknown = await host.run(req(['not-a-mode']));
    assert.equal(unknown.exitCode, 64);
  });

  it('classifies a real spawn failure (a pinned file that is not an executable) as SPAWN_FAILED, with no exit code', async () => {
    const fake = join(run, 'not-an-executable.exe');
    writeFileSync(fake, 'this is not a PE image');
    const host = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: fake, approvedExecutableSha256: sha256File(fake) });
    hosts.push(host);
    await new Promise((x) => setTimeout(x, 100));
    const before = procWraps();
    const r = await host.run({ runId: uid(), executablePath: fake, args: [], cwd: repo, environment: env() });
    assert.equal(r.outcome, 'SPAWN_FAILED');
    await new Promise((x) => setTimeout(x, 100));
    assert.equal(r.exitCode, null);
    assert.equal(r.signal, null);
    assert.equal(r.stdoutUtf8, '');
    assert.equal(procWraps(), before);
    // the host is usable again after a failed spawn, with a new id
    assert.equal((await host.run({ runId: uid(), executablePath: fake, args: [], cwd: repo, environment: env() })).outcome, 'SPAWN_FAILED');
  });

  it('enforces an exact byte budget per stream: exactly at the limit is allowed, one byte over is OUTPUT_LIMIT_EXCEEDED', async () => {
    const at = await mk({ maxStdoutBytes: 9, maxStderrBytes: 9 }).run(req(['echo', '0', 'plain']));
    assert.equal(at.outcome, 'EXITED');
    assert.equal(at.stdoutTruncated, false);
    assert.equal(at.stderrTruncated, false);
    const over = await mk({ maxStdoutBytes: 8 }).run(req(['echo', '0', 'plain']));
    assert.equal(over.outcome, 'OUTPUT_LIMIT_EXCEEDED');
    assert.equal(over.stdoutTruncated, true);
    assert.equal(over.stdoutUtf8, 'ECHO_OUT'); // the first 8 bytes of the 9-byte output
    assert.equal(over.stderrTruncated, false);
    const overErr = await mk({ maxStderrBytes: 8 }).run(req(['echo', '0', 'plain']));
    assert.equal(overErr.outcome, 'OUTPUT_LIMIT_EXCEEDED');
    assert.equal(overErr.stderrTruncated, true);
    assert.equal(overErr.stdoutTruncated, false);
  });

  it('never splits a UTF-8 character into replacement text when a budget cuts a multi-byte sequence', async () => {
    // 'héllo € 😀\n' bytes: h(1) é(2) llo(3) space(1) euro(3) space(1) emoji(4) newline(1)
    for (const cap of [2, 3, 7, 8, 9, 10, 11, 13, 14, 15]) {
      const r = await mk({ maxStdoutBytes: cap }).run(req(['echo', '0', 'unicode']));
      assert.equal(r.outcome, 'OUTPUT_LIMIT_EXCEEDED', 'cap ' + cap);
      assert.ok(!r.stdoutUtf8.includes('�'), 'cap ' + cap + ' produced a replacement character');
      assert.ok(Buffer.byteLength(r.stdoutUtf8, 'utf8') <= cap);
      assert.ok('héllo € 😀\n'.startsWith(r.stdoutUtf8));
    }
  });
});

describe('SW-041 single flight, duplicate ids, wrong-run cancel, correct cancel and close', () => {
  it('rejects a concurrent or duplicate run before spawn; a wrong or terminal cancel kills nothing; the right cancel reaps the child', async () => {
    const host = mk();
    const a = uid();
    const pending = host.run(req(['sleep', '20000'], { runId: a }));
    await new Promise((r) => setTimeout(r, 1500)); // let the pre-launch content check finish and the child start
    const handlesWhileRunning = procWraps();
    await rejectsBeforeSpawn(host, req(['echo', '0', 'plain']), 'HOST_BUSY');
    await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { runId: a }), 'DUPLICATE_RUN_ID');
    assert.equal(procWraps(), handlesWhileRunning, 'no second child');
    assert.equal(await host.cancel(uid()), false, 'unknown run id');
    assert.equal(await host.cancel('not valid!'), false, 'malformed run id');
    assert.equal(await host.cancel(a), true);
    const r = await pending;
    assert.equal(r.outcome, 'CANCELLED');
    assert.equal(r.runId, a);
    assert.notEqual(r.exitCode === 0 && r.signal === null, true);
    assert.equal(await host.cancel(a), false, 'a terminal run id cannot be cancelled');
    await rejectsBeforeSpawn(host, req(['echo', '0', 'plain'], { runId: a }), 'DUPLICATE_RUN_ID');
    assert.equal((await host.run(req(['echo', '0', 'plain']))).outcome, 'EXITED', 'the host is usable again with a new id');
  });

  it('close is idempotent, cancels the owned child, and refuses new runs', async () => {
    const host = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA });
    const a = uid();
    const pending = host.run(req(['sleep', '20000'], { runId: a }));
    await new Promise((r) => setTimeout(r, 1500));
    const c1 = host.close();
    const c2 = host.close();
    assert.equal(c1, c2);
    await c1;
    await host.close();
    const r = await pending;
    assert.equal(r.outcome, 'CANCELLED');
    await rejectsBeforeSpawn(host, req(['echo', '0', 'plain']), 'HOST_CLOSED');
    assert.equal(await host.cancel(a), false);
    const idle = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA });
    await idle.close();
    await idle.close();
  });
});

describe('SW-044 pre-launch executable content check (defense in depth; NOT atomic launch identity, NOT confinement)', () => {
  // All of these use a task-owned COPY of the Node binary inside the SW-044 scratch tree, never the installed one.
  let copyDir, copyExe, copySha, peStamp;
  let nextMarker = 0;
  const hostFor = (sha = copySha) => {
    const h = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: copyExe, approvedExecutableSha256: sha });
    hosts.push(h);
    return h;
  };
  // Each launch attempt uses a distinct marker directory; the fixture can create only a file named owned.txt inside the scratch tree.
  const markerReq = () => {
    const dir = join(run, 'marker-' + (nextMarker += 1));
    mkdirSync(dir);
    const marker = join(dir, 'owned.txt');
    return { marker, request: { runId: uid(), executablePath: copyExe, args: [FIXTURE, 'write-owned', marker], cwd: repo, environment: env() } };
  };
  const flipStamp = (restoreTimes) => {
    const before = statSync(copyExe);
    const fd = openSync(copyExe, 'r+');
    const b = Buffer.alloc(4);
    readSync(fd, b, 0, 4, peStamp);
    b[0] ^= 0xff;
    writeSync(fd, b, 0, 4, peStamp);
    if (restoreTimes) futimesSync(fd, before.atime, before.mtime);
    closeSync(fd);
  };
  const settle = async () => { for (let i = 0; i < 60 && procWraps() > 0; i += 1) await new Promise((x) => setTimeout(x, 50)); }; // earlier children finish draining
  const patchByte = (value) => { const fd = openSync(copyExe, 'r+'); writeSync(fd, Buffer.from([value]), 0, 1, peStamp); closeSync(fd); };

  before(() => {
    copyDir = join(run, 'owned-bin');
    mkdirSync(copyDir);
    copyExe = join(copyDir, 'owned-node.exe');
    copyFileSync(EXE, copyExe);
    copySha = sha256File(copyExe);
    assert.equal(copySha, EXE_SHA, 'the owned copy is byte-identical to the pinned Node binary');
    const head = Buffer.alloc(64);
    const fd = openSync(copyExe, 'r');
    readSync(fd, head, 0, 64, 0);
    peStamp = head.readUInt32LE(0x3c) + 8; // PE TimeDateStamp: four bytes the loader does not need
    closeSync(fd);
  });

  it('POSITIVE: the owned binary with the matching trusted digest launches the benign fixture and keeps normal semantics', async () => {
    const host = hostFor();
    const { marker, request } = markerReq();
    const r = await host.run(request);
    assert.equal(r.outcome, 'EXITED');
    assert.equal(r.exitCode, 0);
    assert.equal(r.processTreeTerminated, null);
    assert.equal(readFileSync(marker, 'utf8'), 'SW041_OWNED\n');
    const echo = await host.run({ runId: uid(), executablePath: copyExe, args: [FIXTURE, 'echo', '0', 'plain'], cwd: repo, environment: env() });
    assert.equal(echo.stdoutUtf8, 'ECHO_OUT\n');
  });

  it('REPRODUCES SW-043: bytes changed in place with size, file id and mtime preserved are rejected BEFORE any spawn, and the host recovers', async () => {
    const host = hostFor();
    const idBefore = statSync(copyExe, { bigint: true });
    const mtimeBefore = statSync(copyExe).mtimeMs;
    flipStamp(true);
    try {
      const idAfter = statSync(copyExe, { bigint: true });
      assert.equal(idAfter.size, idBefore.size);
      assert.equal(idAfter.ino, idBefore.ino);
      assert.equal(idAfter.dev, idBefore.dev);
      assert.notEqual(sha256File(copyExe), copySha, 'the content really changed');
      assert.ok(Math.abs(statSync(copyExe).mtimeMs - mtimeBefore) < 1, 'mtime was restored (to the millisecond)');
      const { marker, request } = markerReq();
      await settle();
      const before = procWraps();
      assert.equal(await code(() => host.run(request)), 'EXECUTABLE_DIGEST_MISMATCH');
      assert.equal(procWraps(), before, 'nothing was spawned');
      assert.equal(existsSync(marker), false, 'the fixture never launched');
      // the same id was not spent and the host is not locked: restore the bytes and the same request now runs
      flipStamp(true);
      assert.equal(sha256File(copyExe), copySha);
      const ok = await host.run(request);
      assert.equal(ok.outcome, 'EXITED');
      assert.equal(readFileSync(marker, 'utf8'), 'SW041_OWNED\n');
    } finally {
      if (sha256File(copyExe) !== copySha) flipStamp(true);
    }
  });

  it('a replacement file with identical bytes but a NEW file id is rejected by the identity policy even though the digest matches', async () => {
    const host = hostFor();
    const old = copyExe + '.old';
    renameSync(copyExe, old);
    copyFileSync(old, copyExe);
    try {
      assert.equal(sha256File(copyExe), copySha, 'digest is identical');
      assert.notEqual(statSync(copyExe, { bigint: true }).ino, statSync(old, { bigint: true }).ino, 'file id differs');
      const { marker, request } = markerReq();
      assert.equal(await code(() => host.run(request)), 'EXECUTABLE_MISMATCH');
      assert.equal(existsSync(marker), false);
    } finally {
      unlinkSync(copyExe);
      renameSync(old, copyExe);
    }
    const { marker, request } = markerReq();
    assert.equal((await host.run(request)).outcome, 'EXITED', 'the original file is accepted again');
    assert.equal(existsSync(marker), true);
  });

  it('a missing pinned file and a changed length are rejected before any spawn', async () => {
    const host = hostFor();
    const gone = copyExe + '.gone';
    renameSync(copyExe, gone);
    try {
      const { marker, request } = markerReq();
      assert.equal(await code(() => host.run(request)), 'EXECUTABLE_MISMATCH');
      assert.equal(existsSync(marker), false);
    } finally { renameSync(gone, copyExe); }
    const originalSize = statSync(copyExe).size;
    appendFileSync(copyExe, Buffer.from([0]));
    try {
      const { marker, request } = markerReq();
      assert.equal(await code(() => host.run(request)), 'EXECUTABLE_MISMATCH');
      assert.equal(existsSync(marker), false);
    } finally { truncateSync(copyExe, originalSize); }
    assert.equal(sha256File(copyExe), copySha);
  });

  it('MUTATION WHILE HASHING at the real hashing boundary: observable mutations fail closed (a mutation after the last read is not detectable)', async (t) => {
    const host = hostFor();
    const tally = { rejected: 0, launched: 0 };
    const original = Buffer.alloc(1);
    { const fd = openSync(copyExe, 'r'); readSync(fd, original, 0, 1, peStamp); closeSync(fd); }
    try {
      for (let attempt = 0; attempt < 6 && tally.rejected < 2; attempt += 1) {
        const { marker, request } = markerReq();
        let flip = 0;
        const timer = setInterval(() => { flip += 1; patchByte(flip % 2 === 0 ? original[0] : original[0] ^ 0xff); }, 3);
        let result;
        try { result = await host.run(request).then((r) => ({ r }), (e) => ({ e })); } finally { clearInterval(timer); }
        patchByte(original[0]);
        if (result.e) {
          assert.ok(['EXECUTABLE_UNSTABLE', 'EXECUTABLE_DIGEST_MISMATCH'].includes(result.e.code), String(result.e.code));
          assert.equal(existsSync(marker), false, 'a rejected run never launched');
          tally.rejected += 1;
        } else {
          assert.equal(result.r.outcome, 'EXITED');
          tally.launched += 1; // the mutation landed after the final check: the remaining race, reported not hidden
        }
      }
    } finally { patchByte(original[0]); }
    t.diagnostic('mutation-while-hashing tally ' + JSON.stringify(tally));
    assert.ok(tally.rejected >= 1, 'at least one in-flight mutation was observed and rejected');
    assert.equal(sha256File(copyExe), copySha, 'the owned copy was restored');
  });

  it('requires a 64-hex trusted digest at construction; a wrong digest is rejected per run before any spawn', async () => {
    const make = (sha) => { try { createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: copyExe, approvedExecutableSha256: sha }); return 'NO_ERROR'; } catch (e) { return e instanceof ProcessHostError ? e.code : 'OTHER'; } };
    for (const bad of [undefined, null, '', 5, {}, [], copySha.slice(1), copySha + '0', 'g'.repeat(64), '0x' + copySha.slice(2), ' ' + copySha, copySha + '\n', [copySha]]) {
      assert.equal(make(bad), 'CONFIG_INVALID', String(bad));
    }
    try { createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: copyExe }); assert.fail('omitted digest accepted'); } catch (e) { assert.equal(e.code, 'CONFIG_INVALID'); }
    assert.equal(make(copySha.toUpperCase()), 'NO_ERROR');
    const wrong = hostFor('0'.repeat(64));
    const { marker, request } = markerReq();
    await settle();
    const before = procWraps();
    assert.equal(await code(() => wrong.run(request)), 'EXECUTABLE_DIGEST_MISMATCH');
    assert.equal(procWraps(), before);
    assert.equal(existsSync(marker), false);
  });

  it('the expected digest cannot be supplied or overridden per run: any extra request key is refused before any spawn', async () => {
    const host = hostFor();
    for (const extra of [{ approvedExecutableSha256: copySha }, { approvedExecutableSha256: '0'.repeat(64) }, { expectedSha256: copySha }, { sha256: copySha }, { shell: true }, { digest: copySha }]) {
      const { marker, request } = markerReq();
      await rejectsBeforeSpawn(host, { ...request, ...extra }, 'REQUEST_INVALID');
      assert.equal(existsSync(marker), false);
    }
    await rejectsBeforeSpawn(host, [], 'REQUEST_INVALID');
  });

  it('a cancel or close that arrives during the content check yields a truthful non-launch outcome and no later spawn', async () => {
    const host = hostFor();
    const a = markerReq();
    const pendingA = host.run(a.request);
    // Immediately after run(): the single-flight slot is held while the file is being hashed.
    await rejectsBeforeSpawn(host, markerReq().request, 'HOST_BUSY');
    await rejectsBeforeSpawn(host, { ...markerReq().request, runId: a.request.runId }, 'DUPLICATE_RUN_ID');
    assert.equal(await host.cancel(a.request.runId), true);
    const r = await pendingA;
    assert.equal(r.outcome, 'CANCELLED');
    assert.equal(r.exitCode, null);
    assert.equal(r.signal, null);
    assert.equal(r.stdoutUtf8, '');
    assert.equal(r.processTreeTerminated, null);
    await new Promise((x) => setTimeout(x, 1500));
    assert.equal(existsSync(a.marker), false, 'no child was ever started for the cancelled run');
    await rejectsBeforeSpawn(host, { ...markerReq().request, runId: a.request.runId }, 'DUPLICATE_RUN_ID');
    const next = markerReq();
    assert.equal((await host.run(next.request)).outcome, 'EXITED', 'the host is usable after a pre-launch cancel');
    const closing = hostFor();
    const c = markerReq();
    const pendingC = closing.run(c.request);
    await closing.close();
    assert.equal((await pendingC).outcome, 'CANCELLED');
    await new Promise((x) => setTimeout(x, 1500));
    assert.equal(existsSync(c.marker), false);
    await rejectsBeforeSpawn(closing, markerReq().request, 'HOST_CLOSED');
  });

  it('a failed content check never leaves the host locked or the id spent', async () => {
    const host = hostFor();
    flipStamp(true);
    const { marker, request } = markerReq();
    try {
      for (let i = 0; i < 3; i += 1) assert.equal(await code(() => host.run(request)), 'EXECUTABLE_DIGEST_MISMATCH');
    } finally { flipStamp(true); }
    assert.equal(sha256File(copyExe), copySha);
    assert.equal((await host.run(request)).outcome, 'EXITED');
    assert.equal(existsSync(marker), true);
  });
});

describe('SW-041 static boundary: no shell, no inherited environment, no sandbox claim, no consumer', () => {
  it('the host source uses shell:false and an explicit environment, and has no shell helper, vendor name or sandbox flag', () => {
    const src = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'boundedProcessHost.ts'), 'utf8');
    assert.match(src, /shell: false/);
    assert.match(src, /windowsHide: true/);
    assert.match(src, /detached: false/);
    assert.equal((src.match(/(?<![.\w])spawn\(/g) ?? []).length, 1, 'exactly one direct child_process spawn call');
    assert.equal((src.match(/\bsupervisor\.spawn\(/g) ?? []).length, 1, 'SW-046: process creation may also be delegated to the trusted supervisor, in one place only');
    assert.doesNotMatch(src, /\.\.\.process\.env|env: process\.env|execSync|execFile|\bexec\(|\bfork\(|taskkill|powershell|cmd\.exe|shell: true/i);
    assert.doesNotMatch(src.replace(/\/\*[\s\S]*?\*\//g, ''), /sandboxVerified|codex|claude|openai|anthropic/i);
    assert.doesNotMatch(src, /sandboxVerified\s*[:?]/);
  });

  it('SW-044: the expected digest comes only from trusted constructor configuration, never from a request, the environment or live file contents', () => {
    const src = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'boundedProcessHost.ts'), 'utf8');
    const stripped = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.match(stripped, /config\.approvedExecutableSha256/);
    assert.doesNotMatch(stripped, /request\.[A-Za-z]*[Ss]ha/);
    assert.doesNotMatch(stripped, /process\.env\.[A-Za-z_]*(SHA|DIGEST|HASH)/i);
    assert.doesNotMatch(stripped, /sandboxVerified|OS_ENFORCED|processTreeTerminated:\s*true/);
  });

  it('nothing in the secure daemon, HTTP, coordinator, extension or contracts imports the host', () => {
    const files = ['bootstrap/secureMain.ts', 'bootstrap/main.ts', 'bootstrap/app.ts', 'bootstrap/operatorConsole.ts', 'bootstrap/privateDataRoot.ts', 'transports/http/secureRoutes.ts',
      'runs/durableIntentCoordinator.ts', 'projects/pairedAuthority.ts', 'storage/sqliteLedger.ts', 'plugins/registry/operationCatalog.ts'];
    // SW-106: secureMain may also compose the fixed pinned transport-helper lifecycle.
    // Neither composition grants direct host access to HTTP, C10 or other consumers.
    const ALLOWED_IMPORT = "from '../runtime/provisionedExecution.js'";
    const TUNNEL_IMPORT = "from '../runtime/tunnelLifecycle.js'";
    for (const f of files) {
      const text = readFileSync(join(ROOT, 'apps', 'daemon', 'src', ...f.split('/')), 'utf8');
      if (f === 'bootstrap/secureMain.ts') {
        assert.equal(text.split(ALLOWED_IMPORT).length - 1, 1, 'exactly one import of the provisioned-execution composition');
        assert.equal(text.split(TUNNEL_IMPORT).length - 1, 1, 'exactly one import of the fixed tunnel lifecycle');
        assert.doesNotMatch(text.split(ALLOWED_IMPORT).join('').split(TUNNEL_IMPORT).join(''), /boundedProcessHost|runtime\//, f);
      } else {
        assert.doesNotMatch(text, /boundedProcessHost|runtime\//, f);
      }
    }
    const tunnel = readFileSync(join(ROOT,'apps/daemon/src/runtime/tunnelLifecycle.ts'),'utf8');
    assert.doesNotMatch(tunnel,/child_process|boundedProcessHost|(?<![.\w])spawn\(/);
    assert.equal((tunnel.match(/\bsupervisor\.spawn\(/g)??[]).length,1);
    assert.match(tunnel,/TUNNEL_CLIENT_SHA256/);
    assert.doesNotMatch(readFileSync(join(ROOT,'apps/daemon/src/transports/mcp/gatewayServer.ts'),'utf8'),/runtime\/|tunnelLifecycle|child_process|boundedProcessHost/);
    for (const f of ['secureMain.js', 'main.js']) assert.doesNotMatch(readFileSync(join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', f), 'utf8'), /boundedProcessHost/, f);
  });
});
