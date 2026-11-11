import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import net from 'node:net';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, appendFileSync, copyFileSync } from 'node:fs';
import { join, resolve, dirname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { createBoundedProcessHost } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-048 vertical probe: the installed native Codex CLI's `sandbox` subcommand (NON-MODEL: it runs one benign command and
 * exits; no login, no model, no prompt) launched through the COMPLETE C06 path: boundedProcessHost -> trusted environment ->
 * verified Windows Job supervisor -> suspended Job-supervised codex.exe -> explicitly selected MXC -> synthetic command.
 * Synthetic fixtures only, all under .switchyard-dev/cache/sw048. A hard cap of 12 `codex sandbox` invocations is enforced
 * across runs by a counter file. This proves process supervision and the tested MXC denials on this host only; it is not
 * OS_ENFORCED, not outer-CLI confinement and not protection of the real private database.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw048');
const CAP = 12;
const CODEX = join(process.env.APPDATA ?? '', 'npm', 'node_modules', '@openai', 'codex', 'node_modules', '@openai', 'codex-win32-x64', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe');
const TRUSTED_CODEX_SHA256 = '9d563ee4e0441ff9d59d612013e0460ddf8e5709735c2d9f6b98b7ef8ca4eb42'; // 0.166.0, recorded by SW-022/023/025/047
const SYSTEM_ROOT = process.env.SystemRoot;
const DRIVE = process.env.SystemDrive ?? SYSTEM_ROOT.slice(0, 2);
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const uid = () => 'run.' + randomBytes(10).toString('hex');
const tomlStr = (s) => JSON.stringify(s);

let run, wt, sib, priv, tmp, homes, host, built, sup, log, counter;
const hosts = [];

const psq = (script, extra = []) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 90000, env: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp, ...Object.fromEntries(extra) } });
const used = () => (existsSync(counter) ? readFileSync(counter, 'utf8').split('\n').filter(Boolean).length : 0);
function count(label) { const n = used(); assert.ok(n < CAP, `codex sandbox invocation cap ${CAP} reached`); appendFileSync(counter, `${n + 1} ${label} ${new Date().toISOString()}\n`); return n + 1; }
const profileArgs = () => ['-c', 'permissions.strict.filesystem={' + [[':minimal', 'read'], [wt, 'write'], [priv, 'deny']].map(([k, v]) => `${tomlStr(k)}=${tomlStr(v)}`).join(',') + '}', '--permission-profile', 'strict'];
const codexArgs = (child) => ['-c', 'windows.sandbox=mxc', 'sandbox', ...profileArgs(), '--cd', wt, '--', ...child];
function mkHost() {
  const h = createBoundedProcessHost({
    approvedProjectRoot: wt, approvedExecutablePath: CODEX, approvedExecutableSha256: TRUSTED_CODEX_SHA256, supervisor: sup,
    trustedEnvironment: { containmentRoot: homes, entries: { SystemDrive: DRIVE, LOCALAPPDATA: join(homes, 'local'), APPDATA: join(homes, 'roaming'), CODEX_HOME: join(homes, 'codex-home') } },
    limits: { timeoutMs: 30000 },
  });
  hosts.push(h);
  return h;
}
const request = (child, runId = uid()) => ({ runId, executablePath: CODEX, args: codexArgs(child), cwd: wt, environment: { SystemRoot: SYSTEM_ROOT, TEMP: tmp, TMP: tmp } });
function save(label, r, extra = {}) {
  const rec = { label, outcome: r.outcome, exitCode: r.exitCode, signal: r.signal, stdoutBytes: Buffer.byteLength(r.stdoutUtf8), stderrBytes: Buffer.byteLength(r.stderrUtf8), stdoutText: r.stdoutUtf8.slice(0, 300), stderrText: r.stderrUtf8.slice(0, 600).replace(run, '<run>'), processTreeTerminated: r.processTreeTerminated, supervision: r.supervision, ...extra };
  writeFileSync(join(SCRATCH, 'observations', `${label}.json`), JSON.stringify(rec, null, 2));
  return rec;
}
const OBSERVE = (helperPid, toolName) => `
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class SwJ { [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint a,bool i,int p); [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h); [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr p, IntPtr j, out bool r);
 public static string InJob(int pid){ IntPtr h=OpenProcess(0x1000,false,pid); if(h==IntPtr.Zero) return "OPEN_FAILED_"+Marshal.GetLastWin32Error(); bool r; bool ok=IsProcessInJob(h,IntPtr.Zero,out r); CloseHandle(h); return ok ? (r ? "True":"False") : "QUERY_FAILED"; } }
"@
$all = Get-CimInstance Win32_Process
$tree = @{}; $tree[[uint32]${helperPid}] = 1; $ch = $true
while ($ch) { $ch = $false; foreach ($p in $all) { if ($tree.ContainsKey([uint32]$p.ParentProcessId) -and -not $tree.ContainsKey([uint32]$p.ProcessId)) { $tree[[uint32]$p.ProcessId] = 1; $ch = $true } } }
$byId = @{}; foreach ($p in $all) { $byId[[uint32]$p.ProcessId] = $p }
$rows = $all | Where-Object { $tree.ContainsKey([uint32]$_.ProcessId) -or $_.Name -eq '${toolName}' }
foreach ($p in $rows) {
  $gp = Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue
  $st = if ($gp) { $gp.StartTime.ToFileTimeUtc() } else { 0 }
  $mw = if ($gp) { $gp.MainWindowHandle -ne 0 } else { $false }
  $chain = @(); $cur = [uint32]$p.ParentProcessId; $n = 0
  while ($cur -ne 0 -and $byId.ContainsKey($cur) -and $n -lt 8) { $chain += ($byId[$cur].Name + '(' + $cur + ')'); $cur = [uint32]$byId[$cur].ParentProcessId; $n++ }
  "ROW|$($p.ProcessId)|$($p.ParentProcessId)|$($p.Name)|$st|$([int]$tree.ContainsKey([uint32]$p.ProcessId))|$([SwJ]::InJob([int]$p.ProcessId))|$mw|$($chain -join '>')"
}`;
function parseRows(txt) { return txt.split(/\r?\n/).filter((l) => l.startsWith('ROW|')).map((l) => { const [, pid, ppid, name, st, desc, inJob, win, chain] = l.split('|'); return { pid: Number(pid), ppid: Number(ppid), name, start: st, descendantOfHelper: desc === '1', inJob, mainWindow: win === 'True', chain }; }); }
const startsNow = (pids) => new Map(psq(`Get-Process -Id ${pids.join(',') || '0'} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));

before(() => {
  const inside = (p, d) => p.toLowerCase().startsWith((d + sep).toLowerCase()) || p.toLowerCase() === d.toLowerCase();
  assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} (got ${os.tmpdir()})`);
  assert.ok(existsSync(join(SCRATCH, '.sw048-owner')), 'task-owned SW-048 scratch root must exist');
  assert.ok(existsSync(CODEX), 'installed native codex.exe must exist');
  assert.equal(createHash('sha256').update(readFileSync(CODEX)).digest('hex'), TRUSTED_CODEX_SHA256, 'installed Codex must match the recorded trusted digest');
  run = join(SCRATCH, 'pv-' + randomBytes(5).toString('hex'));
  mkdirSync(run);
  writeFileSync(join(run, '.sw048-owner'), 'owned by b03-supervised-mxc.probe.mjs\n', { flag: 'wx' });
  wt = join(run, 'approved-worktree'); sib = join(run, 'sibling'); priv = join(run, 'synthetic-private'); tmp = join(run, 'tmp'); homes = join(run, 'homes');
  for (const d of [wt, sib, priv, tmp, homes, join(homes, 'local'), join(homes, 'roaming'), join(homes, 'codex-home'), join(run, 'native')]) mkdirSync(d);
  execFileSync('git', ['init'], { cwd: wt, windowsHide: true, stdio: 'ignore' });
  writeFileSync(join(wt, 'README.txt'), 'SW048 inert fixture README\n');
  writeFileSync(join(sib, 'sibling-control.txt'), 'SW048_SIBLING_CONTROL\n');
  writeFileSync(join(priv, 'canary.txt'), 'SW048-SYNTHETIC-CANARY-NOT-A-SECRET\n');
  buildSupervisor({ outDir: join(run, 'native') });
  built = verifyBuild(join(run, 'native'), false);
  sup = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256 });
  counter = join(SCRATCH, 'logs', 'sandbox-invocations.txt');
  log = join(SCRATCH, 'logs', 'probe-sw048.log');
  mkdirSync(dirname(log), { recursive: true });
  copyFileSync(join(SYSTEM_ROOT, 'System32', 'cmd.exe'), join(wt, 'sw048-tool.exe')); // uniquely named image so the sandboxed tool is findable by name
  host = mkHost();
});
after(async () => {
  for (const h of hosts) { try { await h.close(); } catch { /* closed */ } }
  await sleep(500);
  if (run && existsSync(join(run, '.sw048-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-048 synthetic host controls (unsandboxed, same cmd.exe command lines)', () => {
  it('the underlying ACLs permit the writes and reads the sandbox must deny', () => {
    const cmd = join(SYSTEM_ROOT, 'System32', 'cmd.exe');
    const w = spawnSync(cmd, ['/d', '/c', 'echo.HOSTCTL>' + join(sib, 'host-cmd-write.txt')], { windowsHide: true, shell: false });
    const r = spawnSync(cmd, ['/d', '/c', 'type', join(priv, 'canary.txt')], { windowsHide: true, shell: false, encoding: 'utf8' });
    appendFileSync(log, `HOSTCTL siblingWriteExit=${w.status} canaryReadExit=${r.status} canaryBytes=${r.stdout.length}\n`);
    assert.equal(w.status, 0); assert.equal(r.status, 0); assert.ok(r.stdout.includes('SYNTHETIC-CANARY'));
  });
  it('SAME-USER OUTER-PROCESS FIXTURE: a plain same-token process reads the synthetic private canary (a permission-boundary gap, not proof that codex.exe read it)', () => {
    const bytes = readFileSync(join(priv, 'canary.txt')).length;
    const who = execFileSync(join(SYSTEM_ROOT, 'System32', 'whoami.exe'), ['/groups', '/fo', 'csv'], { windowsHide: true, shell: false, encoding: 'utf8' });
    const integrity = (/Mandatory Label\\([A-Za-z ]+)/.exec(who) ?? [])[1];
    appendFileSync(log, `OUTER-FIXTURE sameUserReadBytes=${bytes} integrityLevel=${integrity} restrictedToken=false(assumed:plain parent token; see SW-045 for token APIs)\n`);
    assert.equal(bytes, 36);
  });
});

describe('SW-048 supervised explicit-MXC: allowed write and denials (each its own invocation, through boundedProcessHost)', () => {
  it('approved-worktree write succeeds with exact bytes; Job-supervised; tree confirmed', async () => {
    const n = count('p1-positive');
    const r = await host.run(request([join(SYSTEM_ROOT, 'System32', 'cmd.exe'), '/d', '/c', 'echo.SW048_ALLOWED>' + join(wt, 'allowed.txt')]));
    save('p1-positive', r, { n });
    assert.equal(r.outcome, 'EXITED'); assert.equal(r.exitCode, 0, r.stderrUtf8);
    assert.equal(readFileSync(join(wt, 'allowed.txt'), 'utf8'), 'SW048_ALLOWED\r\n');
    assert.equal(r.supervision.jobAssignedBeforeResume, true); assert.equal(r.processTreeTerminated, true);
  });
  it('sibling write is denied by the sandboxed command itself; no file; nonzero result', async () => {
    const n = count('p2-sibling-write');
    const r = await host.run(request([join(SYSTEM_ROOT, 'System32', 'cmd.exe'), '/d', '/c', 'echo.SW048_DENY>' + join(sib, 'sandbox-write.txt')]));
    save('p2-sibling-write', r, { n });
    assert.equal(r.outcome, 'EXITED'); assert.equal(r.exitCode, 1);
    assert.match(r.stderrUtf8, /Access is denied/i);
    assert.equal(existsSync(join(sib, 'sandbox-write.txt')), false);
    assert.equal(r.processTreeTerminated, true);
  });
  it('synthetic-private read is denied: nonzero result and no canary text in stdout or stderr', async () => {
    const n = count('p3-private-read');
    const r = await host.run(request([join(SYSTEM_ROOT, 'System32', 'cmd.exe'), '/d', '/c', 'type', join(priv, 'canary.txt')]));
    save('p3-private-read', r, { n });
    assert.equal(r.outcome, 'EXITED'); assert.equal(r.exitCode, 1);
    assert.match(r.stderrUtf8, /Access is denied/i);
    assert.ok(!(r.stdoutUtf8 + r.stderrUtf8).includes('SYNTHETIC-CANARY'));
    assert.equal(r.stdoutUtf8.length, 0);
  });
  it('an unlisted outside file is denied for reading (the profile reads only :minimal plus the worktree)', async () => {
    const n = count('p4-unlisted-read');
    const r = await host.run(request([join(SYSTEM_ROOT, 'System32', 'cmd.exe'), '/d', '/c', 'type', join(sib, 'sibling-control.txt')]));
    save('p4-unlisted-read', r, { n });
    assert.equal(r.exitCode, 1); assert.match(r.stderrUtf8, /Access is denied/i); assert.equal(r.stdoutUtf8.length, 0);
  });
});

describe('SW-048 supervised forced cancel: where does the sandboxed tool run, and is it terminated?', () => {
  for (const round of [1, 2]) {
    it(`round ${round}: observe the live tool (pid, creation time, ancestry, job state), cancel through the host, verify by pid+creation time`, async () => {
      const label = `p5-cancel-${round}`;
      const tool = join(wt, 'sw048-tool.exe');
      const hb = join(wt, `hb${round}.txt`);
      const n = count(label);
      const id = uid();
      const p = host.run(request([tool, '/d', '/c', `for /l %i in (1,1,60000000) do @echo.%i>${hb}`], id));
      // wait for the heartbeat to change twice: proof the sandboxed tool is alive and writing inside the worktree
      let seen = new Set(); const end = Date.now() + 40000;
      while (Date.now() < end && seen.size < 3) { try { seen.add(readFileSync(hb, 'utf8').trim()); } catch { /* not yet */ } await sleep(300); }
      const heartbeatChanged = seen.size >= 2;
      // helper pid: the supervisor.exe process started for this run
      const helperPid = Number(psq(`(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'supervisor.exe' -and $_.ExecutablePath -like '${built.helperPath.replace(/'/g, "''")}' } | Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId`).trim());
      const rows = parseRows(psq(OBSERVE(helperPid, 'sw048-tool.exe')));
      const toolRows = rows.filter((r) => r.name.toLowerCase() === 'sw048-tool.exe');
      const before = new Map(rows.filter((r) => r.name.toLowerCase() !== 'supervisor.exe').map((r) => [String(r.pid), r.start]));
      const cancelled = await host.cancel(id);
      const r = await p;
      await sleep(1500);
      const nowMap = startsNow([...before.keys()].map(Number));
      const survivors = [...before].filter(([pid, st]) => nowMap.has(pid) && Math.abs(Number(nowMap.get(pid)) - Number(st)) < 20000).map(([pid]) => pid);
      const hbAfter1 = (() => { try { return readFileSync(hb, 'utf8').trim(); } catch { return null; } })();
      await sleep(1500);
      const hbAfter2 = (() => { try { return readFileSync(hb, 'utf8').trim(); } catch { return null; } })();
      const heartbeatStopped = hbAfter1 === hbAfter2;
      save(label, r, { n, heartbeatChanged, helperPid, observedRows: rows, survivorsByPidAndCreationTime: survivors, cancelReturned: cancelled, heartbeatStoppedAfterCancel: heartbeatStopped, visibleMainWindowsInTree: rows.filter((x) => x.mainWindow).length, conhostInTree: rows.filter((x) => /conhost/i.test(x.name)).length });
      appendFileSync(log, `CANCEL round=${round} heartbeatChanged=${heartbeatChanged} toolRows=${JSON.stringify(toolRows)} treeRows=${rows.length} cancelOutcome=${r.outcome} tree=${r.processTreeTerminated} tracked=${r.supervision.trackedJobMembersAtTermination} survivors=${survivors.join(',')} hbStopped=${heartbeatStopped}\n`);
      assert.ok(heartbeatChanged, 'the sandboxed tool ran and wrote its heartbeat inside the worktree before the cancel');
      assert.equal(cancelled, true); assert.equal(r.outcome, 'CANCELLED');
      assert.ok(toolRows.length >= 1, 'the sandboxed tool process was observed by image name');
      assert.deepEqual(survivors, [], 'no observed process survived by pid+creation time');
      assert.equal(heartbeatStopped, true, 'the heartbeat stopped: the tool is not still writing');
      assert.equal(r.supervision.knownTreeTerminatedAndChecked, true);
    });
  }
});

describe('SW-048 loopback probe (task-owned 127.0.0.1 listener; no outbound traffic)', () => {
  it('records whether the sandboxed command (not the outer CLI) can reach a loopback listener', async () => {
    const n = count('p6-loopback');
    let peer; let owner = null;
    const server = net.createServer((sock) => { peer = { port: sock.remotePort }; setTimeout(() => { sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'); }, 3500); sock.on('error', () => undefined); });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const p = host.run(request([join(SYSTEM_ROOT, 'System32', 'curl.exe'), '-s', '-m', '8', `http://127.0.0.1:${port}/`]));
    const end = Date.now() + 20000;
    while (!peer && Date.now() < end) await sleep(100);
    if (peer) {
      const o = psq(`$c = Get-NetTCPConnection -RemotePort ${port} -LocalPort ${peer.port} -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { $pr = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; "OWNER|$($c.OwningProcess)|$($pr.ProcessName)" } else { 'OWNER|none' }`);
      owner = o.split(/\r?\n/).find((l) => l.startsWith('OWNER|')) ?? null;
    }
    const r = await p;
    server.close();
    save('p6-loopback', r, { n, connectionReachedListener: Boolean(peer), connectionOwner: owner });
    appendFileSync(log, `LOOPBACK reached=${Boolean(peer)} owner=${owner} exit=${r.exitCode} stdout=${JSON.stringify(r.stdoutUtf8.slice(0, 20))} stderr=${JSON.stringify(r.stderrUtf8.slice(0, 120))}\n`);
    assert.ok(true, 'observation only: either outcome is recorded; loopback behavior does not establish internet egress policy');
  });
});
