import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, symlinkSync, renameSync, rmdirSync, copyFileSync, openSync, readSync, writeSync, closeSync } from 'node:fs';
import { join, resolve, dirname, relative } from 'node:path';
import { rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost, ProcessHostError } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-048 contract tests for the C06 trusted runtime environment (an optional, frozen, trusted-construction extension of the
 * existing boundedProcessHost). Every process is the benign task-owned fixture run by the installed Node. No agent, no model,
 * no shell. These tests prove environment handling only; they prove nothing about filesystem confinement.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw048');
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'b03ProcessFixture.mjs');
const EXE = realpathSync.native(process.execPath);
const EXE_SHA = createHash('sha256').update(readFileSync(EXE)).digest('hex');
const SYSTEM_ROOT = process.env.SystemRoot;
const DRIVE = (process.env.SystemDrive ?? SYSTEM_ROOT.slice(0, 2));
const uid = () => 'run.' + randomBytes(12).toString('hex');
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

let run, repo, tmp, homes, outside, localA, homeB, sup, built;
const hosts = [];
const cfg = (entries, root = homes) => ({ containmentRoot: root, entries });
function mk(trusted, { supervisor, extra } = {}) {
  const h = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, trustedEnvironment: trusted, supervisor, ...extra });
  hosts.push(h);
  return h;
}
const env = (over = {}) => ({ SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp, ...over });
const req = (args, over = {}) => ({ runId: uid(), executablePath: EXE, args: [FIXTURE, ...args], cwd: repo, environment: env(), ...over });
const code = async (fn) => { try { await fn(); } catch (e) { return e instanceof ProcessHostError && e.message === e.code ? e.code : 'OTHER:' + e?.message; } return 'NO_ERROR'; };
const ctorCode = (trusted) => { try { createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, trustedEnvironment: trusted }); return 'NO_ERROR'; } catch (e) { return e instanceof ProcessHostError ? e.code : 'OTHER:' + e?.message; } };
const valueOf = async (host, name, over = {}) => (await host.run(req(['echo', '0', 'envvalue', name], over))).stdoutUtf8.trim();

before(() => {
  assert.ok(existsSync(join(SCRATCH, '.sw048-owner')), 'task-owned SW-048 scratch root must exist');
  run = join(SCRATCH, 'ct-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw048-owner'), 'owned by b03-trusted-runtime-env.test.mjs\n', { flag: 'wx' });
  repo = join(run, 'repo'); tmp = join(run, 'tmp'); homes = join(run, 'homes'); outside = join(run, 'outside');
  for (const d of [repo, tmp, homes, outside]) mkdirSync(d);
  localA = join(homes, 'local'); homeB = join(homes, 'cli-home');
  mkdirSync(localA); mkdirSync(homeB);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
  mkdirSync(join(run, 'native'));
  buildSupervisor({ outDir: join(run, 'native') });
  built = verifyBuild(join(run, 'native'), false);
  sup = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256 });
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  for (const j of ['junction-home', 'swapped']) { try { rmdirSync(join(homes, j)); } catch { /* absent */ } }
  if (run && existsSync(join(run, '.sw048-owner'))) {
    assert.match(relative(SCRATCH, realpathSync.native(run)), /^ct-[a-f0-9]{10}$/, 'cleanup stays in this fixture root');
    // Yield during retries so pending process/handle close callbacks can finish on Windows.
    // Keep the existing retry budget and report a final failure rather than swallowing it.
    await rm(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
  }
});

describe('SW-048 defaults are unchanged', () => {
  it('without a trusted environment the original strict allowlist still rejects every extra key', async () => {
    const host = mk(undefined);
    for (const k of ['LOCALAPPDATA', 'CODEX_HOME', 'SystemDrive', 'APPDATA', 'USERPROFILE', 'NODE_OPTIONS']) {
      const before = procWraps();
      assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { environment: env({ [k]: localA }) }))), 'ENV_INVALID', k);
      assert.equal(procWraps(), before);
    }
    assert.equal((await host.run(req(['echo', '0', 'plain']))).outcome, 'EXITED');
  });
});

describe('SW-048 trusted environment: construction validation (every case fails closed with CONFIG_INVALID)', () => {
  it('rejects malformed configuration shapes', () => {
    for (const bad of [null, 5, 'x', [], { entries: { A: localA } }, { containmentRoot: homes }, { containmentRoot: homes, entries: {}, extra: 1 },
      { containmentRoot: homes, entries: null }, { containmentRoot: homes, entries: [] }, { containmentRoot: homes, entries: Object.create({ inherited: 1 }) },
      { containmentRoot: join(run, 'missing'), entries: { A_B: localA } }, { containmentRoot: 'relative', entries: { A_B: localA } },
      { containmentRoot: homes + '\\..\\homes', entries: { A_B: localA } },
      { containmentRoot: homes, entries: Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`K${i}`, localA])) }]) {
      assert.equal(ctorCode(bad), 'CONFIG_INVALID', JSON.stringify(bad));
    }
  });
  it('rejects bad, reserved, loader-hook and credential-shaped names, and case-insensitive duplicates', () => {
    for (const name of ['1X', 'A-B', 'A B', '', 'A'.repeat(65), 'TEMP', 'tmp', 'Path', 'PATHEXT', 'ComSpec', 'USERPROFILE', 'HOME', 'HOMEPATH', 'APPDATA_X;', 'PSModulePath', 'NODE_OPTIONS', 'NODE_PATH',
      'NPM_CONFIG_X', 'GIT_ASKPASS', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES', 'JAVA_TOOL_OPTIONS', 'PYTHONPATH', 'ELECTRON_RUN_AS_NODE', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY',
      'GITHUB_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'MY_TOKEN', 'APP_SECRET', 'DB_PASSWORD', 'SESSION_DIR', 'COOKIE_JAR', 'APPROVAL_PROOF', 'PAIRING_DIR', 'BEARER_DIR', 'SystemRoot', 'WINDIR']) {
      assert.equal(ctorCode(cfg({ [name]: localA })), 'CONFIG_INVALID', name);
    }
    assert.equal(ctorCode(cfg({ CLI_HOME: localA, cli_home: homeB })), 'CONFIG_INVALID', 'duplicate by case');
  });
  it('rejects bad values: non-string, empty, control or NUL, relative, missing, file, outside the root, traversal, link, wrong SystemDrive', () => {
    const file = join(homes, 'a-file.txt'); writeFileSync(file, 'x');
    symlinkSync(outside, join(homes, 'junction-home'), 'junction');
    for (const value of [5, null, undefined, {}, [], '', 'x\u0000y', localA + '\n', 'relative', join(homes, 'missing'), file, outside, join(homes, '..', 'outside'), join(homes, 'local', '..', '..', 'outside'),
      join(homes, 'junction-home'), '\\\\server\\share\\x', '\\\\?\\' + localA, homes + '\\sub\\..\\local']) {
      assert.equal(ctorCode(cfg({ CLI_DIR: value })), 'CONFIG_INVALID', String(value));
    }
    assert.equal(ctorCode(cfg({ SystemDrive: 'Z:' })), 'CONFIG_INVALID');
    assert.equal(ctorCode(cfg({ SystemDrive: DRIVE + '\\' })), 'CONFIG_INVALID');
    assert.equal(ctorCode(cfg({ SystemDrive: localA })), 'CONFIG_INVALID');
    assert.equal(ctorCode(cfg({ CLI_DIR: SYSTEM_ROOT })), 'CONFIG_INVALID', 'a real directory outside the containment root');
    assert.equal(ctorCode(cfg({ CLI_DIR: localA }, SYSTEM_ROOT)), 'CONFIG_INVALID', 'the root itself must be a directory inside which the value lies');
    assert.equal(ctorCode(cfg({ SystemDrive: DRIVE, LOCALAPPDATA: localA, CLI_HOME: homeB })), 'NO_ERROR');
    rmdirSync(join(homes, 'junction-home'));
  });
});

describe('SW-048 trusted environment: propagation, isolation from the request and live re-validation (plain host)', () => {
  it('passes exactly the approved entries with their canonical values and nothing from the parent', async () => {
    process.env.OPENAI_API_KEY = 'sw048-parent-only-canary'; process.env.SW048_PARENT_ONLY = 'x'; process.env.NODE_OPTIONS = '--no-warnings';
    try {
      const host = mk(cfg({ SystemDrive: DRIVE, LOCALAPPDATA: localA, CLI_HOME: homeB }));
      assert.equal((await valueOf(host, 'LOCALAPPDATA')).toLowerCase(), ('LOCALAPPDATA=' + realpathSync.native(localA)).toLowerCase());
      assert.equal((await valueOf(host, 'CLI_HOME')).toLowerCase(), ('CLI_HOME=' + realpathSync.native(homeB)).toLowerCase());
      assert.equal((await valueOf(host, 'SystemDrive')).toLowerCase(), ('SystemDrive=' + DRIVE).toLowerCase());
      for (const n of ['OPENAI_API_KEY', 'SW048_PARENT_ONLY', 'NODE_OPTIONS', 'CODEX_HOME']) assert.equal(await valueOf(host, n), `${n}=<unset>`, n);
      const keys = JSON.parse((await host.run(req(['echo', '0', 'keys']))).stdoutUtf8);
      for (const k of ['LOCALAPPDATA', 'CLI_HOME', 'SYSTEMDRIVE', 'SYSTEMROOT', 'TEMP', 'TMP']) assert.ok(keys.includes(k), k + ' present in ' + keys.join(','));
      writeFileSync(join(SCRATCH, 'logs', 'observed-plain-host-env-keys.json'), JSON.stringify(keys) + '\n');
    } finally { delete process.env.OPENAI_API_KEY; delete process.env.SW048_PARENT_ONLY; delete process.env.NODE_OPTIONS; }
  });
  it('a run request can never add, replace or shadow a trusted entry (or any non-allowlisted key)', async () => {
    const host = mk(cfg({ SystemDrive: DRIVE, LOCALAPPDATA: localA }));
    for (const k of ['LOCALAPPDATA', 'localappdata', 'SystemDrive', 'systemdrive', 'CLI_HOME', 'NODE_OPTIONS']) {
      const before = procWraps();
      assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { environment: env({ [k]: outside }) }))), 'ENV_INVALID', k);
      assert.equal(procWraps(), before);
    }
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { trustedEnvironment: { entries: {} } }))), 'REQUEST_INVALID');
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { containmentRoot: outside }))), 'REQUEST_INVALID');
  });
  it('changing the configuration object after construction has no effect (frozen copy)', async () => {
    const entries = { SystemDrive: DRIVE, LOCALAPPDATA: localA };
    const c = cfg(entries);
    const host = mk(c);
    entries.LOCALAPPDATA = outside; entries.EXTRA_ONE = outside; c.containmentRoot = outside;
    assert.equal((await valueOf(host, 'LOCALAPPDATA')).toLowerCase(), ('LOCALAPPDATA=' + realpathSync.native(localA)).toLowerCase());
    assert.equal(await valueOf(host, 'EXTRA_ONE'), 'EXTRA_ONE=<unset>');
  });
  it('a directory replaced by a junction or removed after construction is refused before any process (re-validated every run)', async () => {
    const d = join(homes, 'swapped'); mkdirSync(d);
    const host = mk(cfg({ LOCALAPPDATA: d }));
    assert.equal((await host.run(req(['echo', '0', 'plain']))).outcome, 'EXITED');
    renameSync(d, d + '-moved'); symlinkSync(outside, d, 'junction');
    const before = procWraps();
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain']))), 'ENV_INVALID');
    rmdirSync(d); rmSync(d + '-moved', { recursive: true });
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain']))), 'ENV_INVALID', 'removed');
    assert.equal(procWraps(), before);
  });
  it('original semantics are preserved with a trusted environment: digest check, single flight, duplicate id, cancel, request-key allowlist', async () => {
    const t = join(run, 'node-copy.exe'); copyFileSync(EXE, t);
    const sha = createHash('sha256').update(readFileSync(t)).digest('hex');
    const h1 = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: t, approvedExecutableSha256: sha, trustedEnvironment: cfg({ LOCALAPPDATA: localA }) });
    hosts.push(h1);
    const fd = openSync(t, 'r+'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, 0x80); writeSync(fd, Buffer.from([b[0] ^ 1]), 0, 1, 0x80); closeSync(fd);
    assert.equal(await code(() => h1.run({ runId: uid(), executablePath: t, args: [FIXTURE, 'echo', '0', 'plain'], cwd: repo, environment: env() })), 'EXECUTABLE_DIGEST_MISMATCH');
    const host = mk(cfg({ LOCALAPPDATA: localA })); const a = uid();
    const p = host.run(req(['sleep', '20000'], { runId: a }));
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain']))), 'HOST_BUSY');
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { runId: a }))), 'DUPLICATE_RUN_ID');
    await new Promise((r) => setTimeout(r, 1500));
    assert.equal(await host.cancel(a), true);
    assert.equal((await p).outcome, 'CANCELLED');
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { approvedExecutableSha256: EXE_SHA }))), 'REQUEST_INVALID');
  });
});

describe('SW-048 trusted environment through the Windows supervisor (exact environment block)', () => {
  it('the supervised child receives exactly the request allowlist plus the approved entries', async () => {
    const host = mk(cfg({ SystemDrive: DRIVE, LOCALAPPDATA: localA, CLI_HOME: homeB }), { supervisor: sup });
    const r = await host.run(req(['echo', '0', 'keys']));
    assert.equal(r.outcome, 'EXITED');
    assert.equal(r.processTreeTerminated, true);
    const keys = JSON.parse(r.stdoutUtf8).sort();
    writeFileSync(join(SCRATCH, 'logs', 'observed-supervised-env-keys.json'), JSON.stringify(keys) + '\n');
    assert.deepEqual(keys, ['CLI_HOME', 'LOCALAPPDATA', 'SYSTEMDRIVE', 'SYSTEMROOT', 'TEMP', 'TMP'], 'the helper passes an exact block; no OS-added variables');
    assert.equal((await valueOf(host, 'CLI_HOME')).toLowerCase(), ('CLI_HOME=' + realpathSync.native(homeB)).toLowerCase());
  });
  it('more than 8 total entries is refused by the host before any process (the helper limit)', async () => {
    const dirs = Array.from({ length: 6 }, (_, i) => { const d = join(homes, 'e' + i); mkdirSync(d); return d; });
    const host = mk(cfg(Object.fromEntries(dirs.map((d, i) => ['E_' + i, d]))), { supervisor: sup });
    const before = procWraps();
    assert.equal(await code(() => host.run(req(['echo', '0', 'plain'], { environment: env({ WINDIR: SYSTEM_ROOT }) }))), 'ENV_INVALID');
    assert.equal(procWraps(), before);
  });
});

describe('SW-048 static boundary', () => {
  it('the host adds no vendor-specific branch, no environment-controlled switch, and reads only SystemDrive/SystemRoot from the process environment for this feature', () => {
    const src = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'boundedProcessHost.ts'), 'utf8');
    const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.doesNotMatch(code, /codex|claude|openai|anthropic|\bmxc\b|LOCALAPPDATA|CODEX_HOME/i, 'no vendor or sandbox-specific branch or name in executable host code');
    const envReads = [...code.matchAll(/process\.env\.([A-Za-z_]+)/g)].map((m) => m[1]);
    assert.deepEqual([...new Set(envReads)].sort(), ['SystemDrive', 'SystemRoot', 'WINDIR', 'windir']);
    assert.doesNotMatch(code, /request\.[A-Za-z]*(trusted|containment)/i);
  });
});
