import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync, copyFileSync, appendFileSync } from 'node:fs';
import { join, resolve, dirname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { REVIEWED_AGENT_BUILDS, stagedEntrypointOf, verifyTree, stagedDirOf } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-050 vertical probe: the restricted Low-integrity execution identity through boundedProcessHost with real Windows processes:
 * repeated cancel/timeout/natural lifecycles with pid+creation-time residue checks, a scoped window observation, and a
 * NON-MODEL smoke of the installed Codex CLI (--version and --help only; at most 4 invocations, counted across runs) under a
 * disposable task-owned CODEX_HOME. A successful --version proves only that the binary starts under the identity: not
 * authenticated, not model-backed, not tool execution. Synthetic fixtures only; nothing here is OS_ENFORCED.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw050');
const FIXTURE_SRC = join(ROOT, 'tests', 'fixtures', 'b03ProcessFixture.mjs');
const NODE = realpathSync.native(process.execPath);
const NODE_SHA = createHash('sha256').update(readFileSync(NODE)).digest('hex');
const SYSTEM_ROOT = process.env.SystemRoot;
const DRIVE = process.env.SystemDrive ?? SYSTEM_ROOT.slice(0, 2);
const ICACLS = join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
// SW-075: the TRUSTED Codex identity is the reviewed, staged 0.167.0 build (SW-067 staging; the whole tree is verified against REVIEWED_AGENT_BUILDS), NOT whatever the user happens to have
// installed. The SW-050 assertion compared the user's INSTALLED copy with the 0.166.0 digest recorded by SW-022/023/025/047/049; that record is preserved below as history and is still
// checked against the installed copy, but only as an observation: the installed copy is never what this probe runs. The executable that runs is verified by digest against the
// reviewed record, exactly as strictly as before (a different digest still fails the test).
const CODEX_INSTALLED = join(process.env.APPDATA ?? '', 'npm', 'node_modules', '@openai', 'codex', 'node_modules', '@openai', 'codex-win32-x64', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe');
const SW050_HISTORICAL_CODEX_0_166_0_SHA256 = '9d563ee4e0441ff9d59d612013e0460ddf8e5709735c2d9f6b98b7ef8ca4eb42'; // codex-cli 0.166.0 as recorded by SW-022/023/025/047/049
const REVIEWED_CODEX = REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64'];
const CODEX_SRC = stagedEntrypointOf(join(ROOT, '.switchyard-data', 'agents'), REVIEWED_CODEX);
const TRUSTED_CODEX_SHA256 = REVIEWED_CODEX.files.find((f) => f.rel === REVIEWED_CODEX.entrypoint).sha256;
const TRUSTED_CODEX_VERSION = REVIEWED_CODEX.version;
const CODEX_CAP = 4;
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uid = () => 'run.' + randomBytes(10).toString('hex');

let run, wt, ctmp, fx, homes, fixture, sup, log, counter, built, codexCopy;
const hosts = [];
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 90000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
const treePids = (dir, tag) => readdirSync(dir).filter((f) => f.startsWith(tag + '-n') && f.endsWith('.pid')).map((f) => Number(readFileSync(join(dir, f), 'utf8')));
async function waitTree(dir, tag, n) { const end = Date.now() + 15000; while (Date.now() < end) { try { const p = treePids(dir, tag); if (p.length >= n) return p; } catch { /* not yet */ } await sleep(100); } throw new Error('tree did not form'); }
const used = () => (existsSync(counter) ? readFileSync(counter, 'utf8').split('\n').filter(Boolean).length : 0);
const nodeReq = (fxArgs, over = {}) => ({ runId: uid(), executablePath: NODE, args: [...NODE_FLAGS, fixture, ...fxArgs], cwd: wt, environment: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp }, ...over });
const mkHost = (opts = {}) => { const h = createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, supervisor: sup, ...opts }); hosts.push(h); return h; };

before(() => {
  const inside = (p, d) => p.toLowerCase().startsWith((d + sep).toLowerCase()) || p.toLowerCase() === d.toLowerCase();
  assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} (got ${os.tmpdir()})`);
  assert.ok(existsSync(join(SCRATCH, '.sw050-owner')), 'task-owned SW-050 scratch root must exist');
  run = join(SCRATCH, 'pv-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw050-owner'), 'owned by b03-restricted-identity.probe.mjs\n', { flag: 'wx' });
  [wt, ctmp, fx, homes] = ['wt', 'ctmp', 'fx', 'homes'].map((n) => join(run, n));
  for (const d of [wt, ctmp, fx, homes, join(homes, 'local'), join(homes, 'roaming'), join(homes, 'codex-home'), join(run, 'native'), join(run, 'bin')]) mkdirSync(d);
  execFileSync('git', ['init'], { cwd: wt, windowsHide: true, stdio: 'ignore' });
  for (const d of [wt, ctmp, homes]) { ic(d, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(d, '/setintegritylevel', '(OI)(CI)L'); }
  for (const d of [fx, join(run, 'bin')]) ic(d, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  fixture = join(fx, 'b03ProcessFixture.mjs'); copyFileSync(FIXTURE_SRC, fixture);
  buildSupervisor({ outDir: join(run, 'native') });
  built = verifyBuild(join(run, 'native'), false);
  sup = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  // SW-075: the cap of 4 non-model invocations is kept, now per REVIEWED BUILD (the earlier file counted the 0.166.0 installation of SW-050 and is preserved untouched as history)
  // SW-078: the cap (4 non-model --version/--help calls) applies per reviewed build AND per task epoch; SW-075/SW-077 used up the previous allowance. A new epoch is a deliberate edit of CAP_EPOCH, and every earlier counter file is preserved.
  const CAP_EPOCH = 'sw078';
  counter = join(SCRATCH, 'logs', `codex-invocations-${REVIEWED_CODEX.id}-${CAP_EPOCH}.txt`); log = join(SCRATCH, 'logs', 'probe-sw050.log');
  mkdirSync(dirname(log), { recursive: true });
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  await sleep(500);
  if (run && existsSync(join(run, '.sw050-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-050 vertical: repeated restricted lifecycles through the host', () => {
  it('cancel x2, timeout x1 and natural exit x2: every outcome confirmed, every identity gone', async () => {
    const tally = { CANCELLED: 0, TIMEOUT: 0, EXITED: 0, verified: 0, treeConfirmed: 0, survivors: 0 };
    const trial = async (kind, i) => {
      const host = mkHost(kind === 'timeout' ? { limits: { timeoutMs: 3500 } } : {}); const id = uid();
      const life = kind === 'natural' ? '2500' : '25000';
      const p = host.run(nodeReq(['tree', '2', ctmp, `${kind[0]}${i}`, life], { runId: id }));
      const before = identities(await waitTree(ctmp, `${kind[0]}${i}`, 3));
      if (kind === 'cancel') assert.equal(await host.cancel(id), true);
      const r = await p;
      tally[r.outcome] += 1;
      if (r.supervision.childTokenVerified) tally.verified += 1;
      if (r.processTreeTerminated === true) tally.treeConfirmed += 1;
      await sleep(600);
      tally.survivors += survivors(before).length;
      appendFileSync(log, JSON.stringify({ kind, i, outcome: r.outcome, tree: r.processTreeTerminated, verified: r.supervision.childTokenVerified, tracked: r.supervision.trackedJobMembersAtTermination, durationMs: r.durationMs }) + '\n');
    };
    await trial('cancel', 0); await trial('cancel', 1); await trial('timeout', 0); await trial('natural', 0); await trial('natural', 1);
    appendFileSync(log, 'TALLY ' + JSON.stringify(tally) + '\n');
    assert.deepEqual(tally, { CANCELLED: 2, TIMEOUT: 1, EXITED: 2, verified: 5, treeConfirmed: 5, survivors: 0 });
  });
  it('a running restricted tree owns zero visible windows; hidden console hosts are disclosed separately', async () => {
    const host = mkHost(); const id = uid();
    const p = host.run(nodeReq(['tree', '2', ctmp, 'w', '25000'], { runId: id }));
    const pids = await waitTree(ctmp, 'w', 3);
    const out = psq(`$ids = @(${pids.join(',')}); $k = Get-CimInstance Win32_Process | Where-Object { $ids -contains $_.ParentProcessId -or $ids -contains $_.ProcessId }; ($k | ForEach-Object { $_.Name }) -join ','; 'VISIBLE=' + @(Get-Process -Id $ids -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 }).Count`);
    const visible = Number(/VISIBLE=(\d+)/.exec(out)?.[1] ?? NaN);
    appendFileSync(log, `WINDOWS visibleMainWindow=${visible} procs=${out.split(/\r?\n/)[0]}\n`);
    assert.equal(visible, 0);
    await host.cancel(id); await p;
  });
});

describe('SW-050 vertical: NON-MODEL installed CLI smoke under the restricted identity (max 4 invocations)', () => {
  it('codex --version and --help start under the restricted Low-integrity token inside the Job, with disposable state', async (t) => {
    if (!existsSync(CODEX_SRC)) return t.skip('reviewed Codex 0.167.0 is not staged (npm run centcom -- stage-codex)');
    // the whole staged tree and its entrypoint must match the reviewed record (strict: any difference fails), and the entrypoint digest is the one the host will pin
    assert.deepEqual(verifyTree(stagedDirOf(join(ROOT, '.switchyard-data', 'agents'), REVIEWED_CODEX.id), REVIEWED_CODEX), { ok: true });
    assert.equal(createHash('sha256').update(readFileSync(CODEX_SRC)).digest('hex'), TRUSTED_CODEX_SHA256, 'staged Codex must match the reviewed digest');
    // history, observation only: what the user's own installation is (never executed by this probe)
    if (existsSync(CODEX_INSTALLED)) { const d = createHash('sha256').update(readFileSync(CODEX_INSTALLED)).digest('hex'); appendFileSync(log, `INSTALLED_CODEX ${d === TRUSTED_CODEX_SHA256 ? 'matches-reviewed-0.167.0' : d === SW050_HISTORICAL_CODEX_0_166_0_SHA256 ? 'matches-historical-sw050-0.166.0' : 'other-build'}\n`); }
    codexCopy = join(run, 'bin', 'codex.exe'); copyFileSync(CODEX_SRC, codexCopy); // the install lives under the user profile, which the restricted token cannot read
    const host = mkHost({ approvedExecutablePath: codexCopy, approvedExecutableSha256: TRUSTED_CODEX_SHA256,
      trustedEnvironment: { containmentRoot: homes, entries: { SystemDrive: DRIVE, LOCALAPPDATA: join(homes, 'local'), APPDATA: join(homes, 'roaming'), CODEX_HOME: join(homes, 'codex-home') } } });
    for (const [label, args, expect] of [['version', ['--version'], new RegExp('codex-cli ' + TRUSTED_CODEX_VERSION.split('.').join('[.]'))], ['help', ['--help'], /Usage: codex/]]) {
      assert.ok(used() < CODEX_CAP, 'codex invocation cap');
      appendFileSync(counter, `${used() + 1} sw050-${label} ${new Date().toISOString()}\n`);
      const r = await host.run({ runId: uid(), executablePath: codexCopy, args, cwd: wt, environment: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
      appendFileSync(log, `CODEX ${label} outcome=${r.outcome} exit=${r.exitCode} stdoutBytes=${Buffer.byteLength(r.stdoutUtf8)} stderrBytes=${Buffer.byteLength(r.stderrUtf8)} identity=${r.supervision.executionIdentity} tokenVerified=${r.supervision.childTokenVerified} job=${r.supervision.jobAssignedBeforeResume} tree=${r.processTreeTerminated}\n`);
      assert.equal(r.outcome, 'EXITED', r.stderrUtf8); assert.equal(r.exitCode, 0); assert.match(r.stdoutUtf8, expect);
      assert.equal(r.supervision.childTokenVerified, true); assert.equal(r.supervision.jobAssignedBeforeResume, true); assert.equal(r.processTreeTerminated, true);
    }
  });
});

describe('SW-050 vertical: residue', () => {
  it('after every host is closed no task process and no ProcessWrap handle remain', async () => {
    for (const h of hosts) await h.close();
    await sleep(1500);
    const left = psq(`@(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ($_.CommandLine -like '*${run.replace(/\\/g, '\\\\').replace(/'/g, "''")}*' -or ($_.ExecutablePath -and $_.ExecutablePath -like '${run.replace(/'/g, "''")}\\*')) }).Count`).trim();
    const wraps = process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;
    appendFileSync(log, `RESIDUE matching=${left} processWraps=${wraps}\n`);
    assert.equal(left, '0'); assert.equal(wraps, 0);
  });
});
