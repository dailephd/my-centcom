import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { RETURN_PAGE_TEXT, startReturnPageServer } from '../fixtures/b05ReturnPage.mjs';

/**
 * SW-062 OPT-IN probe: REAL Chrome native messaging in the project-local Chromium 141 (unbranded build -> it reads HKCU\Software\Chromium\NativeMessagingHosts,
 * NOT Google Chrome's key). It needs ONE test-only per-user registry value, so it runs ONLY with CENTCOM_ALLOW_TEST_HKCU=1 (an explicit user decision), refuses
 * to touch a value that already exists, and deletes the value in `after` even on failure.
 *
 *   CENTCOM_ALLOW_TEST_HKCU=1 node --test tests/vertical/b08-native-chromium.probe.mjs
 *
 * Proves in a real browser: nativeMessaging permission + allowed_origins pinning, silent session establishment with no pairing, one-click Run, pushed status,
 * Insert Draft, service-worker stop -> silent reconnect, daemon kill -> restart through the host, extension reload -> resume. Still NOT: the toolbar gesture,
 * the native side panel, Google Chrome itself, chatgpt.com.
 */

const ALLOWED = process.env.CENTCOM_ALLOW_TEST_HKCU === '1';
const root = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const dist = (rel) => import(pathToFileURL(path.join(root, 'apps', 'daemon', 'dist', ...rel.split('/'))).href);
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw062b', 'native');
const DATA_PARENT = path.join(root, '.switchyard-data', 'sw062b');
const REG = path.join(process.env.SystemRoot, 'System32', 'reg.exe');
const KEY = 'HKCU\\Software\\Chromium\\NativeMessagingHosts\\com.my_centcom.bridge';
const PLUGIN = 'plugin.native-probe'; const OP = 'op.echo'; const PROJECT = 'project.native-probe';
const EXPECTED = RETURN_PAGE_TEXT + '\n';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const id = crypto.randomBytes(4).toString('hex');
const regQuery = () => { try { return execFileSync(REG, ['query', KEY, '/ve'], { windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { return undefined; } };

let launchBrowser, dataRoot, run, context, panel, pageServer, pagePort, extId, registered = false, paths, scriptPath;

const step = (m) => console.log('STEP', new Date().toISOString().slice(11, 19), m);
const text = (x) => panel.evaluate((i) => document.getElementById(i).textContent, x);
async function waitStatus(re, ms = 90000) {
  const seen = []; const end = Date.now() + ms;
  while (Date.now() < end) { let s = ''; try { s = await text('wf-status'); } catch { /* panel reloading */ } if (seen.at(-1) !== s) seen.push(s); if (re.test(s)) return seen; await sleep(150); }
  throw new Error(`timeout ${re}; seen ${seen.join(' > ')}; detail ${await text('wf-detail').catch(() => '')}`);
}
const PS = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const psRun = (cmd) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', cmd], { windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const procList = () => { const o = psRun('Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress'); return o ? [].concat(JSON.parse(o)) : []; };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
const lc = (x) => String(x ?? '').toLowerCase();
const inJob = (pid) => psRun(`Add-Type -Namespace W -Name J -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool IsProcessInJob(IntPtr h, IntPtr j, out bool r); [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool b, uint p);'; $h=[W.J]::OpenProcess(0x1000,$false,${pid}); $r=$false; [void][W.J]::IsProcessInJob($h,[IntPtr]::Zero,[ref]$r); $r`);
/** Kills every native-host process (cmd launcher + node host) of THIS test's private root on sight for the given time. Records what it killed. */
function startKiller(seconds) {
  const log = path.join(run, 'killer-' + crypto.randomBytes(3).toString('hex') + '.txt');
  const needle = dataRoot.replace(/'/g, "''");
  const script = `$end=(Get-Date).AddSeconds(${seconds}); while((Get-Date) -lt $end){ Get-CimInstance Win32_Process -Filter "Name='node.exe' OR Name='cmd.exe'" | Where-Object { $_.CommandLine -and $_.ProcessId -ne $PID -and $_.CommandLine.IndexOf('${needle}',[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.CommandLine -match 'native-host|nativeHost' } | ForEach-Object { Add-Content -Path '${log}' -Value ($_.ProcessId.ToString()+' '+$_.Name); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }`;
  const child = spawn(PS, ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, stdio: 'ignore' });
  const done = new Promise((r) => child.on('exit', r));
  return { done, killed: () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split(/\r?\n/).filter(Boolean) : []) };
}
const launches = () => { const db = new DatabaseSync(path.join(dataRoot, 'secure-ledger.db'), { readOnly: true }); try { return db.prepare('SELECT COUNT(*) n FROM run_launches').get().n; } finally { db.close(); } };
const stopWorkers = async () => { const cdp = await context.newCDPSession(panel); await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers'); };
const poke = async () => { await panel.evaluate(() => { const b = document.getElementById('wf-primary'); const r = document.getElementById('wf-repair'); if (/repair/i.test(b.textContent) && !b.disabled) b.click(); else if (!r.disabled) r.click(); }).catch(() => undefined); };
const daemonCount = () => procList().filter((p) => p.Name === 'node.exe' && lc(p.CommandLine).includes(lc(paths.daemonEntry))).length;
async function recover(re, ms = 120000) { // poke the panel's repair control until the status matches; the run state itself is durable
  const end = Date.now() + ms; let last = '';
  while (Date.now() < end) { last = await text('wf-status').catch(() => ''); if (re.test(last)) return last; if (/^Not connected/.test(last)) await poke(); await sleep(400); }
  throw new Error('recover timeout ' + re + ' last=' + last);
}
async function captureOnFreshPage() {
  const page = await context.newPage();
  await page.goto(`http://127.0.0.1:${pagePort}/native`, { waitUntil: 'load' });
  await page.evaluate(() => window.pick('lit')); await page.bringToFront();
  await panel.click('#wf-capture'); await waitStatus(/^Captured/);
  return page;
}
const runtimeRec = () => { try { return JSON.parse(fs.readFileSync(path.join(dataRoot, 'run', 'daemon.json'), 'utf8')); } catch { return undefined; } };

describe('SW-062 REAL native messaging in Chromium (opt-in: test-only HKCU value)', { skip: ALLOWED ? false : 'set CENTCOM_ALLOW_TEST_HKCU=1 to allow ONE test-only HKCU\\Software\\Chromium native-host value (removed afterwards)' }, () => {
  before(async () => {
    assert.equal(regQuery(), undefined, `refusing to overwrite an existing ${KEY}`);
    fs.mkdirSync(SCRATCH, { recursive: true }); fs.mkdirSync(DATA_PARENT, { recursive: true });
    run = path.join(SCRATCH, `r-${id}`); fs.mkdirSync(run);
    const [{ startSecureDaemon }, { assertOrInitializePrivateDataRoot }, layout, setup, { windowsDpapi }] = await Promise.all([
      dist('bootstrap/secureMain.js'), dist('bootstrap/privateDataRoot.js'), dist('bootstrap/installLayout.js'), dist('bootstrap/setup.js'), dist('storage/protectedSecrets.js'),
    ]);
    dataRoot = path.join(DATA_PARENT, `native-${id}`); assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot });
    paths = layout.installPaths(root, dataRoot);
    const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const der = publicKey.export({ type: 'spki', format: 'der' });
    extId = layout.extensionIdFromPublicKeyDer(der);
    const origin = `chrome-extension://${extId}`;
    const project = setup.createScratchProject(path.join(run, 'project'));
    const script = setup.stageBenignScript(root, path.join(run, 'benign'));
    // SW-063: the staged (project-local) copy waits 6 s before answering so a run is observably IN FLIGHT. It is still a no-model, no-network echo.
    const src0 = fs.readFileSync(script, 'utf8');
    assert.ok(src0.includes("process.stdin.on('end', () => {"));
    fs.writeFileSync(script, src0.replace("process.stdin.on('end', () => {", "process.stdin.on('end', async () => { await new Promise((r) => setTimeout(r, RUN_DELAY_MS));").replace('const argv =', 'const RUN_DELAY_MS = 6000; const argv ='));
    scriptPath = script;
    let secret, installationId;
    const d = await startSecureDaemon({ projectRoot: root, dataRoot, approvedProject: { projectId: PROJECT, root: project }, devSmokeProfiles: true, port: 0 });
    try {
      await d.provisionedActions.provisionOperation({ pluginId: PLUGIN, operationId: OP, profileId: 'reference-script-stdin', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script });
      const inst = d.authority.createInstallation(origin); secret = inst.secret; installationId = inst.installationId;
      d.authority.grantOperation(inst.principalId, PROJECT, PLUGIN, OP, 'read', new Date(Date.now() + 3600e3), true, 'RUN_CLICK');
    } finally { await d.close(); }
    const node = fs.realpathSync.native(process.execPath); const now = new Date().toISOString();
    setup.writeHostFiles(paths, {
      schemaVersion: 1, hostVersion: layout.HOST_VERSION, installationId, extensionId: extId, extensionOrigin: origin, projectRoot: root, dataRoot, nodeExe: node, nodeSha256: layout.sha256File(node),
      daemonEntry: paths.daemonEntry, daemonTreeSha256: layout.daemonTreeDigest(root), approvedProject: { projectId: PROJECT, root: project }, devSmokeProfiles: true,
      protectedSecretB64: windowsDpapi.protect(Buffer.from(secret)).toString('base64'), createdAt: now, updatedAt: now,
    }, secret);
    execFileSync(REG, ['add', KEY, '/ve', '/t', 'REG_SZ', '/d', paths.hostManifest, '/f'], { windowsHide: true, stdio: 'ignore' });
    registered = true;
    ({ server: pageServer, port: pagePort } = await startReturnPageServer());
    const extDir = path.join(run, 'ext');
    execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', `--out-dir=${extDir}`, `--capture-test-origin=http://127.0.0.1:${pagePort}`, `--manifest-key=${der.toString('base64')}`], { windowsHide: true, stdio: 'ignore' });
    const pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
    const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
    fs.mkdirSync(path.join(run, 'profile')); const ctmp = path.join(run, 'ctmp'); fs.mkdirSync(ctmp);
    launchBrowser = async () => {
      context = await pw.chromium.launchPersistentContext(path.join(run, 'profile'), {
        executablePath: exe, headless: false, env: { ...process.env, TEMP: ctmp, TMP: ctmp },
        args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
      });
      const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
      assert.equal(sw.url().split('/')[2], extId, 'the pinned key gives the pinned extension id');
      panel = context.pages().find((x) => x.url().startsWith('chrome-extension://')) ?? (await context.newPage());
      await panel.goto(`chrome-extension://${extId}/sidepanel/index.html`, { waitUntil: 'load' });
    };
    await launchBrowser();
  });

  after(async () => {
    try { await context?.close(); } catch { /* closed */ }
    try { pageServer?.close(); pageServer?.closeAllConnections?.(); } catch { /* closed */ }
    if (registered) { try { execFileSync(REG, ['delete', KEY, '/f'], { windowsHide: true, stdio: 'ignore' }); } catch { /* reported below */ } }
    const r = runtimeRec(); if (r) { try { process.kill(r.pid); } catch { /* gone */ } }
    await sleep(1500);
    for (const d of [run, dataRoot]) { try { if (d) fs.rmSync(d, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 }); } catch { /* next run */ } }
    assert.equal(regQuery(), undefined, 'the test-only registry value is gone');
  });

  it('connects through the REAL native host with NO pairing: the daemon is started hidden, the panel is ready', async () => {
    await waitStatus(/^Select an instruction/);
    assert.ok(runtimeRec()?.pid > 0, 'the host started the daemon');
    assert.equal(await panel.evaluate(() => document.getElementById('advanced').open), false, 'the recovery controls stay closed');
    console.log(`NATIVE_MESSAGING_REAL_CHROMIUM=PASS EXTENSION_ID=${extId}`);
  });

  it('one-click Run with pushed status and Insert Draft; then worker stop, daemon kill and extension reload all resume silently', { timeout: 300000 }, async () => {
    const page = await context.newPage();
    await page.goto(`http://127.0.0.1:${pagePort}/native`, { waitUntil: 'load' });
    await page.evaluate(() => window.pick('lit')); await page.bringToFront();
    await panel.click('#wf-capture'); await waitStatus(/^Captured/);
    await panel.click('#wf-primary'); await waitStatus(/^Result ready/);
    step('result ready');
    assert.equal(await text('wf-text'), EXPECTED);
    await page.bringToFront(); await panel.click('#wf-primary'); await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(() => window.composerValue()), EXPECTED);
    const cdp = await context.newCDPSession(panel);
    await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers');
    await sleep(25000); // the next long-poll wakes a NEW worker
    assert.match(await text('wf-status'), /^Inserted as an UNSENT draft/, 'worker restart: 0 re-pairings');
    step('worker restarted ok');
    const pid0 = runtimeRec().pid; process.kill(pid0); await sleep(2000);
    await panel.click('#wf-repair');
    // The panel still shows the previous (durable) status, so the status text alone proves nothing: wait for the NEW daemon record instead.
    for (let i = 0; i < 240 && !(runtimeRec()?.pid > 0 && runtimeRec().pid !== pid0); i++) await sleep(250);
    assert.notEqual(runtimeRec()?.pid, pid0, 'daemon restarted through the host');
    await waitStatus(/^Inserted as an UNSENT draft/);

    step('daemon restarted ok');
    // Chrome quits completely (the extension worker, the native port and every host disappear): the daemon is independent and must survive it
    const dQuit = runtimeRec().pid;
    const closing = context.close();
    const closeState = await Promise.race([closing.then(() => 'CLOSED'), sleep(25000).then(() => 'HUNG')]);
    step('context close: ' + closeState);
    // a daemon that inherited Chrome's handles (libuv bInheritHandles) keeps the browser's pipes open and close() never resolves
    assert.equal(closeState, 'CLOSED', 'the browser closes while the daemon lives (the daemon holds no Chrome handle)');
    await sleep(1000);
    assert.ok(alive(dQuit) && runtimeRec().pid === dQuit, 'the daemon survives Chromium quitting');
    await launchBrowser(); step('browser relaunched');
    await waitStatus(/^Inserted as an UNSENT draft/);
    const db = new DatabaseSync(path.join(dataRoot, 'secure-ledger.db'), { readOnly: true });
    try { assert.equal(db.prepare('SELECT COUNT(*) n FROM run_launches').get().n, 1, 'never re-run'); } finally { db.close(); }
  });

  // ---------------------------------------------------------------------------------------------------------------------------------------------
  // SW-063 lifecycle gate. The native host (Chrome's "helper") is a short-lived process; the daemon is an independent detached process. Killing the
  // helper, stopping the extension worker or crashing the daemon must never duplicate, relaunch or mis-report work.
  // ---------------------------------------------------------------------------------------------------------------------------------------------
  const SETTLED = /^(Inserted|Select|Captured|Result ready)/;

  it('LIFECYCLE 0: process containment is measured (Job membership of the daemon, the browser and the test runner)', () => {
    const rec = runtimeRec(); assert.ok(rec?.pid > 0 && alive(rec.pid), 'a daemon is running');
    const chromeMain = procList().find((x) => x.Name === 'chrome.exe' && lc(x.CommandLine).includes(lc(run)) && !/--type=/.test(x.CommandLine));
    console.log(`JOB_MEMBERSHIP daemon=${inJob(rec.pid)} chromium_main=${chromeMain ? inJob(chromeMain.ProcessId) : 'n/a'} test_runner=${inJob(process.pid)}`);
    console.log(`DAEMON_PROCESSES_FOR_THIS_ROOT=${daemonCount()}`);
    assert.equal(psRun(`(Get-Process -Id ${rec.pid}).MainWindowHandle.ToInt64()`), '0', 'the host-started daemon has no window (VISIBLE_WINDOW_OR_GUI_POPUP_COUNT = 0)');
  });

  it('LIFECYCLE 1: host killed on sight while the daemon is IDLE and the worker restarts: the same daemon survives and is reused; nothing is re-run', { timeout: 200000 }, async () => {
    const before = launches(); const d0 = runtimeRec().pid;
    const k = startKiller(14);
    await stopWorkers(); await panel.reload({ waitUntil: 'load' });
    await sleep(15000); await k.done;
    console.log(`HOST_PROCESSES_KILLED_IDLE=${k.killed().length}`);
    assert.ok(alive(d0), 'daemon survives host termination'); assert.equal(runtimeRec().pid, d0, 'same daemon record');
    await recover(SETTLED);
    assert.equal(runtimeRec().pid, d0, 'reconnect reuses the SAME daemon (no second daemon)');
    assert.equal(launches(), before, 'nothing was launched');
  });

  it('LIFECYCLE 2: host killed during a benign read-only run and again after completion but before return: one launch, one unsent draft', { timeout: 300000 }, async () => {
    const before = launches(); const d0 = runtimeRec().pid;
    const page = await captureOnFreshPage();
    await panel.click('#wf-primary'); await waitStatus(/^(Queued|Running)/, 30000);
    const k1 = startKiller(14); await stopWorkers(); await panel.reload({ waitUntil: 'load' });
    await sleep(15000); await k1.done; // the 6 s run finished and was committed while the helper kept dying
    assert.ok(alive(d0) && runtimeRec().pid === d0, 'daemon and its supervised run were not touched');
    await recover(/^Result ready/);
    assert.equal(await text('wf-text'), EXPECTED);
    const k2 = startKiller(12); await stopWorkers(); await panel.reload({ waitUntil: 'load' }); await sleep(13000); await k2.done;
    await recover(/^Result ready/);
    assert.equal(launches(), before + 1, 'exactly one launch for the run');
    await page.bringToFront(); await panel.click('#wf-primary'); await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(() => window.composerValue()), EXPECTED);
    console.log(`HOST_PROCESSES_KILLED_RUN=${k1.killed().length + k2.killed().length}`);
  });

  it('LIFECYCLE 3: a stale start lock left by a killed host does not delay or break the next connect', { timeout: 200000 }, async () => {
    const d0 = runtimeRec().pid; process.kill(d0); await sleep(1500);
    const dead = spawn(process.execPath, ['-e', '0'], { windowsHide: true, stdio: 'ignore' }); await new Promise((r) => dead.on('exit', r));
    fs.writeFileSync(path.join(dataRoot, 'run', 'start.lock'), String(dead.pid)); // what a host killed right after taking the lock leaves behind
    const t0 = Date.now(); await stopWorkers(); await panel.reload({ waitUntil: 'load' });
    await recover(SETTLED, 90000);
    const ms = Date.now() - t0; console.log(`STALE_LOCK_RECONNECT_MS=${ms}`);
    assert.ok(runtimeRec().pid !== d0 && alive(runtimeRec().pid), 'a fresh daemon was started');
    assert.ok(ms < 20000, `reconnect took ${ms} ms`);
    assert.equal(fs.existsSync(path.join(dataRoot, 'run', 'start.lock')), false, 'lock released');
  });

  it('LIFECYCLE 4: host killed on sight during a COLD start: exactly one daemon results, it survives, the next connect reuses it', { timeout: 200000 }, async () => {
    const d0 = runtimeRec().pid; process.kill(d0); await sleep(1500);
    const k = startKiller(25); await stopWorkers(); await panel.reload({ waitUntil: 'load' });
    await sleep(26000); await k.done;
    console.log(`HOST_PROCESSES_KILLED_COLD_START=${k.killed().length}`);
    await recover(SETTLED, 90000);
    const d1 = runtimeRec().pid; assert.ok(alive(d1) && d1 !== d0);
    assert.equal(daemonCount(), 1, 'exactly one daemon for this private root');
    await stopWorkers(); await panel.reload({ waitUntil: 'load' }); await recover(SETTLED);
    assert.equal(runtimeRec().pid, d1, 'reused');
  });

  it('LIFECYCLE 5: the daemon CRASHES during a run: outcome UNKNOWN, no relaunch, no insertion, no orphan child, durable state recovers', { timeout: 300000 }, async () => {
    const page = await captureOnFreshPage();
    const before = launches(); const d0 = runtimeRec().pid;
    const composerBefore = await page.evaluate(() => window.composerValue());
    await panel.click('#wf-primary'); await waitStatus(/^Running/, 60000);
    process.kill(d0); // hard crash while the supervised child is alive
    await sleep(2500);
    const orphans = procList().filter((x) => x.Name === 'node.exe' && lc(x.CommandLine).includes(lc(scriptPath)));
    console.log(`ORPHAN_CHILDREN_AFTER_DAEMON_CRASH=${orphans.length}`);
    await recover(/^The run outcome is UNKNOWN/, 120000);
    await sleep(8000); // longer than the child's own delay: a relaunch would show here
    assert.equal(launches(), before + 1, 'the crashed run was never relaunched');
    assert.notEqual(runtimeRec().pid, d0);
    assert.equal(orphans.length, 0, 'the supervised child died with its daemon (no unsupervised survivor)');
    assert.equal(await page.evaluate(() => window.composerValue()), composerBefore, 'composer untouched by a crashed run');
    assert.match(await text('wf-status'), /^The run outcome is UNKNOWN/, 'UNKNOWN stays truthful after recovery');
  });
});
