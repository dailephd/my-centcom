import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync, appendFileSync } from 'node:fs';
import { join, resolve, dirname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-046 B03-F vertical probe: real Windows processes only, through the existing boundedProcessHost with a trusted
 * Job supervisor. Measures repeated lifecycle outcomes, process-tree residue by PID + creation time, scoped window and
 * hidden-console observations, handle residue and bounded memory under an output flood. It never starts an agent, a
 * shell or a model, and it proves PROCESS SUPERVISION only (not filesystem confinement, not atomic image identity).
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw046');
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'b03WindowsSupervisorFixture.mjs');
const EXE = realpathSync.native(process.execPath);
const EXE_SHA = createHash('sha256').update(readFileSync(EXE)).digest('hex');
const SYSTEM_ROOT = process.env.SystemRoot;
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uid = () => 'run.' + randomBytes(12).toString('hex');
const procWraps = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

let run, repo, tmp, build, supervisor, log;
const hosts = [];
const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')).map(([p, t]) => [Number(p), t]));
const survivors = (before) => { const now = identities([...before.keys()]); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
const treePids = (dir, tag) => readdirSync(dir).filter((f) => f.startsWith(tag + '-n') && f.endsWith('.pid')).map((f) => Number(readFileSync(join(dir, f), 'utf8')));
async function waitTree(dir, tag, n) { const end = Date.now() + 12000; while (Date.now() < end) { try { const p = treePids(dir, tag); if (p.length >= n) return p; } catch { /* not yet */ } await sleep(100); } throw new Error('tree did not form'); }
const mk = (limits) => { const h = createBoundedProcessHost({ approvedProjectRoot: repo, approvedExecutablePath: EXE, approvedExecutableSha256: EXE_SHA, limits, supervisor }); hosts.push(h); return h; };
const req = (args, over = {}) => ({ runId: uid(), executablePath: EXE, args: [FIXTURE, ...args], cwd: repo, environment: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp }, ...over });

before(() => {
  const inside = (p, d) => p.toLowerCase().startsWith((d + sep).toLowerCase()) || p.toLowerCase() === d.toLowerCase();
  assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} (got ${os.tmpdir()})`);
  assert.ok(existsSync(join(SCRATCH, '.sw046-owner')), 'task-owned SW-046 scratch root must exist');
  run = join(SCRATCH, 'pv-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw046-owner'), 'owned by b03-windows-supervisor.probe.mjs\n', { flag: 'wx' });
  repo = join(run, 'repo'); tmp = join(run, 'tmp'); mkdirSync(repo); mkdirSync(tmp); mkdirSync(join(run, 'native'));
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
  buildSupervisor({ outDir: join(run, 'native') });
  build = verifyBuild(join(run, 'native'), false);
  supervisor = createWindowsJobSupervisor({ helperPath: build.helperPath, helperSha256: build.helperSha256 });
  log = join(SCRATCH, 'logs', 'probe-sw046.log');
  mkdirSync(dirname(log), { recursive: true });
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  await sleep(300);
  if (run && existsSync(join(run, '.sw046-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-046 vertical: repeated lifecycle outcomes through host -> helper -> fixture', () => {
  it('cancel x3, timeout x2 and natural exit x3 each end with a positively confirmed tree and no pid+creation-time survivor', async () => {
    const tally = { CANCELLED: 0, TIMEOUT: 0, EXITED: 0, treeConfirmed: 0, survivors: 0 };
    const trial = async (kind, i) => {
      const dir = join(run, `${kind}${i}`); mkdirSync(dir);
      const host = mk(kind === 'timeout' ? { timeoutMs: 3500 } : undefined); const id = uid();
      const args = kind === 'natural' ? ['leave', '2', dir, 'V', '20000', '3000'] : ['tree', '2', dir, 'V', '25000'];
      const p = host.run(req(args, { runId: id }));
      const before = identities(await waitTree(dir, 'V', 3));
      if (kind === 'cancel') assert.equal(await host.cancel(id), true);
      const r = await p;
      tally[r.outcome] += 1;
      if (r.processTreeTerminated === true) tally.treeConfirmed += 1;
      await sleep(300);
      tally.survivors += survivors(before).length;
      appendFileSync(log, JSON.stringify({ kind, i, outcome: r.outcome, tree: r.processTreeTerminated, tracked: r.supervision.trackedJobMembersAtTermination, total: r.supervision.totalProcessesEverInJob, waitMs: r.supervision.terminationWaitMs, durationMs: r.durationMs }) + '\n');
    };
    for (let i = 0; i < 3; i += 1) await trial('cancel', i);
    for (let i = 0; i < 2; i += 1) await trial('timeout', i);
    for (let i = 0; i < 3; i += 1) await trial('natural', i);
    appendFileSync(log, 'TALLY ' + JSON.stringify(tally) + '\n');
    assert.deepEqual(tally, { CANCELLED: 3, TIMEOUT: 2, EXITED: 3, treeConfirmed: 8, survivors: 0 });
  });
});

describe('SW-046 vertical: window, hidden-console, residue and memory observations', () => {
  it('a running supervised tree owns zero visible top-level windows; hidden console hosts are disclosed separately', async () => {
    const dir = join(run, 'win'); mkdirSync(dir);
    const host = mk(); const id = uid();
    const p = host.run(req(['tree', '2', dir, 'W', '25000'], { runId: id }));
    const pids = await waitTree(dir, 'W', 3);
    const out = psq(`$ids = @(${pids.join(',')}); $kids = Get-CimInstance Win32_Process | Where-Object { $ids -contains $_.ParentProcessId -or $ids -contains $_.ProcessId }; $kids | ForEach-Object { "$($_.Name)" }; "VISIBLE_MAINWINDOW=" + @(Get-Process -Id $ids -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 }).Count`);
    const names = out.split(/\r?\n/).filter(Boolean);
    const visible = Number(/VISIBLE_MAINWINDOW=(\d+)/.exec(out)?.[1] ?? NaN);
    const conhost = names.filter((n) => /^conhost\.exe$/i.test(n)).length;
    appendFileSync(log, `WINDOWS visibleMainWindow=${visible} conhostChildrenOfTree=${conhost} names=${names.join(',')}\n`);
    assert.equal(visible, 0, 'zero visible top-level windows owned by tree processes (method: Get-Process MainWindowHandle; scoped to this tree only)');
    await host.cancel(id); await p;
  });
  it('an output flood stays bounded in memory and ends with confirmed cleanup', async () => {
    const before = process.memoryUsage().rss;
    const host = mk({ maxStdoutBytes: 1048576 });
    const r = await host.run(req(['flood', 'stdout']));
    assert.equal(r.outcome, 'OUTPUT_LIMIT_EXCEEDED');
    assert.equal(r.processTreeTerminated, true);
    assert.ok(r.stdoutUtf8.length <= 1048576);
    const grew = process.memoryUsage().rss - before;
    appendFileSync(log, `FLOOD rssGrowthBytes=${grew}\n`);
    assert.ok(grew < 150 * 1024 * 1024, `rss grew ${grew}`);
  });
  it('after every host is closed no task process and no ProcessWrap handle remain', async () => {
    for (const h of hosts) await h.close();
    await sleep(1500);
    const left = psq(`@(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ($_.CommandLine -like '*${run.replace(/\\/g, '\\\\').replace(/'/g, "''")}*' -or ($_.ExecutablePath -and $_.ExecutablePath -like '${run.replace(/'/g, "''")}\\*') -or ($_.CommandLine -like '*b03WindowsSupervisorFixture.mjs*')) }).Count`).trim();
    if (left !== '0') {
      const detail = psq(`Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ($_.CommandLine -like '*b03WindowsSupervisorFixture.mjs*' -or $_.CommandLine -like '*${run.replace(/\\/g, '\\\\').replace(/'/g, "''")}*') } | ForEach-Object { "$($_.ProcessId) $($_.Name) ppid=$($_.ParentProcessId)" }`);
      appendFileSync(log, 'RESIDUE-DETAIL ' + detail.replace(/\r?\n/g, ' | ') + '\n');
    }
    appendFileSync(log, `RESIDUE processesMatchingTaskPaths=${left} processWraps=${procWraps()}\n`);
    assert.equal(left, '0');
    assert.equal(procWraps(), 0, 'no ProcessWrap handle');
  });
});
