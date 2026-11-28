import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { RunExecutor } from '../../apps/daemon/dist/runs/runExecutor.js';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import { createOperationCatalogFromRegistry } from '../../apps/daemon/dist/plugins/registry/registryOperationCatalog.js';
import { createFiniteCliDriver, PROMPT_PLACEHOLDER } from '../../apps/daemon/dist/plugins/drivers/finiteCliDriver.js';
import { createGitObserver } from '../../apps/daemon/dist/context/gitObservation.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-054 Goal 2: the REAL secure MV3 extension (service worker + panel document) running in project-local headless Chromium with a
 * task-owned profile, talking to a REAL loopback Fastify daemon (secure mode) over HTTP with Chromium-generated Origin headers, a REAL SQLite
 * ledger, and the REAL restricted Low-integrity Job-supervised process host running a deterministic Node FIXTURE (not an agent).
 *
 * What this is NOT: the panel page is loaded directly as an extension page (NOT the native chrome.sidePanel); Playwright clicks are
 * AUTOMATED_TEST_GESTUREs (NOT physical user gestures); there is no ChatGPT page, no selected-text capture and no tab binding in the secure
 * extension variant (the prompt is typed into the panel's preview box); the daemon composition is a trusted TEST composition (the real
 * startSecureDaemon / private data root is not used, and a restart here would be simulated, so it is not claimed).
 * The secure extension is built into a task-local directory so the default fixture build in apps/extension/dist is never replaced.
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw054');
process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(root, '.switchyard-dev', 'tools', 'browsers');
const FIXTURE_SRC = path.join(root, 'tests', 'fixtures', 'b03AgentCliFixture.mjs');
const NODE = fs.realpathSync.native(process.execPath);
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = path.join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = path.join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];
const P = 'plugin.browser';
const PROJECT = 'project.sw054';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => crypto.randomBytes(8).toString('hex');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });

let run, wt, ctmp, fx, native, extDir, profileDir, fixture, gitExe, dbFile;
let app, ledger, authority, coordinator, executor, registry, context, sw, extId, ORIGIN, PANEL_URL, port, panel, principalId, cdpVersion;
const inflight = new Map();
const requests = []; // every HTTP request the daemon saw
const consoleLog = [];
const secrets = { bearer: undefined, approvalCodes: [], pairCodes: [] };

const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
async function waitPids(tag, n) { const end = Date.now() + 40000; while (Date.now() < end) { const f = fs.readdirSync(ctmp).filter((x) => x.startsWith(tag + '-n') && x.endsWith('.pid')); if (f.length >= n) return f.map((x) => Number(fs.readFileSync(path.join(ctmp, x), 'utf8'))); await sleep(100); } throw new Error('tree did not form: ' + tag); }
const captures = () => fs.readdirSync(ctmp).filter((f) => /^stdin-\d+\.bin$/.test(f)).sort();
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const rawQuery = (sql, ...args) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...args).map((r) => ({ ...r })); } finally { db.close(); } };
const stateOf = (runId) => rawQuery('SELECT lifecycle_state s FROM run_intents WHERE run_id=?', runId)[0]?.s;
const runCount = () => rawQuery('SELECT COUNT(*) n FROM run_intents')[0].n;

const sop = (id, mode, extra = []) => ({ id, name: id, description: 'SW-054 fixture ' + mode, effectClass: 'read', inputSchema: {}, executablePolicy: { executable: 'node.exe', args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', mode, ...extra], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }, timeoutMs: 40000, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true, inputTransport: { kind: 'stdin_utf8', maxBytes: 32768 } });
const aop = (id) => { const o = sop(id, 'answer'); delete o.inputTransport; o.executablePolicy.args = [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'answer', '--', PROMPT_PLACEHOLDER]; return o; };

// ---- browser helpers (the panel page is the extension's own page) -------------------------------------------------
async function openPanel() {
  const page = await context.newPage();
  page.on('console', (m) => consoleLog.push(m.text()));
  page.on('pageerror', (e) => consoleLog.push(String(e)));
  await page.goto(PANEL_URL, { waitUntil: 'load' });
  return page;
}
const text = (page, id) => page.evaluate((i) => document.getElementById(i).textContent, id);
async function clickAndWait(page, buttonId, ms = 30000) {
  await page.evaluate(() => { document.getElementById('result').textContent = ''; });
  await page.click(`#${buttonId}`);
  await page.waitForFunction(() => document.getElementById('result').textContent !== '', null, { timeout: ms });
  return (await text(page, 'result')).split('\n')[0]; // SW-062: line 1 is the stable `FAILED <CODE>` / success line
}
async function uiPrepare(page, { op, prompt, project = PROJECT, plugin = P }) {
  await page.fill('#prep-project', project); await page.fill('#prep-plugin', plugin); await page.fill('#prep-operation', op);
  await page.fill('#prep-prompt', prompt);
  const r = await clickAndWait(page, 'prepare-btn');
  return r;
}
async function uiApprove(page, runId) {
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  secrets.approvalCodes.push(a.approvalCode);
  await page.fill('#run-id', runId); await page.fill('#approval-id', a.approvalId); await page.fill('#approval-code', a.approvalCode);
  return clickAndWait(page, 'approve-btn');
}
async function uiPoll(page, runId, terminal, ms = 90000) {
  const seen = []; const end = Date.now() + ms;
  await page.fill('#run-id', runId);
  while (Date.now() < end) {
    const r = await clickAndWait(page, 'status-btn');
    const state = r.split(' ')[1];
    if (seen[seen.length - 1] !== state) seen.push(state);
    if (terminal.includes(state)) return seen;
    await sleep(120);
  }
  throw new Error('timeout waiting for ' + terminal + ' seen=' + seen);
}
const runIdOf = (resultText) => resultText.split(' ')[0];
const NL = (nl) => ['SW-054 browser prompt \u2014 \u201ccurly\u201d and \'single\' quotes', 'tabs:\t\t|', 'slashes: / \\ \\\\ C:\\Users\\x', '```js', 'console.log("h\u00e9llo \u2014 \u4e16\u754c \ud83d\ude80");', '```', 'ends with spaces   ', ''].join(nl);
const exact = (bytes) => { const unit = '\u4e16'.repeat(10000) + '\u00e9'.repeat(1384); assert.equal(Buffer.byteLength(unit, 'utf8'), 32768); return bytes === 32768 ? unit : unit + 'a'; };

function ownedChromeWindows() {
  const script = `$p='${profileDir.replace(/'/g, "''")}'; $r=@(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($p) } | ForEach-Object { $w=0; try { $w=(Get-Process -Id $_.ProcessId -ErrorAction Stop).MainWindowHandle.ToInt64() } catch {}; [pscustomobject]@{pid=$_.ProcessId; win=$w} }); ConvertTo-Json -Compress -InputObject $r`;
  const out = execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, shell: false, timeout: 30000, encoding: 'utf8', env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
  const parsed = JSON.parse(out.trim() || '[]');
  return Array.isArray(parsed) ? parsed : [parsed];
}

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(fs.existsSync(path.join(SCRATCH, '.sw054-owner')), 'task-owned SW-054 scratch root must exist');
  run = path.join(SCRATCH, 'br-' + rid());
  fs.mkdirSync(run);
  fs.writeFileSync(path.join(run, '.sw054-owner'), 'owned by b04-secure-browser.test.mjs\n', { flag: 'wx' });
  [wt, ctmp, fx, native, extDir, profileDir] = ['wt', 'ctmp', 'fx', 'native', 'ext-secure', 'profile'].map((n) => path.join(run, n));
  for (const d of [wt, ctmp, fx, native, profileDir, path.join(run, 'db'), path.join(run, 'cache')]) fs.mkdirSync(d);
  gitExe = execFileSync(path.join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  gitIn(wt, 'init', '-q'); fs.writeFileSync(path.join(wt, 'README.txt'), 'SW-054 disposable project\n'); gitIn(wt, 'add', 'README.txt');
  gitIn(wt, '-c', 'user.name=sw054', '-c', 'user.email=sw054@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L');
  ic(fx, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  fixture = path.join(fx, 'b03AgentCliFixture.mjs'); fs.copyFileSync(FIXTURE_SRC, fixture);

  // secure extension -> task-local directory (the default dist/ fixture build is not touched)
  execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', `--out-dir=${extDir}`], { windowsHide: true, shell: false, stdio: 'ignore' });
  assert.equal(JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8')).name, 'my-centcom Secure Control');

  buildSupervisor({ outDir: native });
  const built = verifyBuild(native, false);
  const sup = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  registry = createVerifiedCapabilityRegistry();
  const ops = [sop('op.stdin', 'stdin-echo'), sop('op.stall', 'stdin-stall', ['--tag', 'stallB']), aop('op.answer'), aop('op.nogrant')];
  await registry.register({ manifestJson: JSON.stringify({ schemaVersion: 1, id: P, kind: 'agent', name: P, version: '0.0.0-fixture', description: 'SW-054 benign fixture CLI', state: 'registered', operations: Object.fromEntries(ops.map((o) => [o.id, o])) }), executablePath: NODE, codeInputPaths: [fixture] });
  const catalog = await createOperationCatalogFromRegistry(registry, ops.map((o) => ({ pluginId: P, operationId: o.id })));
  dbFile = path.join(run, 'db', 'secure-ledger.db');
  ledger = new SqliteLedger(dbFile);
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: catalog.resolve });
  authority.registerApprovedProject(PROJECT, wt);
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  const driver = createFiniteCliDriver({ pluginId: P, registry, supervisor: sup, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1', enableStdinTransport: true });
  executor = new RunExecutor(ledger, authority, driver, createGitObserver({ gitExecutablePath: gitExe }));
  const launcher = {
    launch(pid, runId) { inflight.set(runId, executor.execute(pid, runId).catch(() => undefined)); },
    async cancel(pid, runId) { const r = await executor.cancel(pid, runId); return r.kind === 'CANCEL_REQUESTED' ? 'REQUESTED' : r.kind === 'NOT_FOUND' ? 'NOT_FOUND' : 'NOT_EXECUTING'; },
  };
  const promptCapBytes = (pluginId, operationId) => registry.get(pluginId)?.operations.find((o) => o.operationId === operationId)?.inputTransport?.maxBytes ?? 16384;
  app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger, launcher, promptCapBytes } });
  app.addHook('onRequest', async (req) => { requests.push({ method: req.method, url: req.url, origin: req.headers.origin, hasAuth: typeof req.headers.authorization === 'string' }); });
  app.addHook('onSend', async (req, _reply, payload) => {
    if (req.url === '/v1/pairing/complete' && typeof payload === 'string') { try { const j = JSON.parse(payload); if (j.bearerToken) secrets.bearer = j.bearerToken; } catch { /* error body */ } }
    return payload;
  });
  await app.listen({ host: '127.0.0.1', port: 0 });
  port = app.server.address().port;

  const pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
  const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
  assert.ok(fs.existsSync(exe), 'project-local Chromium must be present (test must not skip)');
  context = await pw.chromium.launchPersistentContext(profileDir, {
    executablePath: exe, headless: false,
    env: { ...process.env, TEMP: ctmp, TMP: ctmp, TMPDIR: ctmp },
    args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--disk-cache-dir=${path.join(run, 'cache')}`, `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
  });
  sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
  extId = sw.url().split('/')[2];
  assert.match(extId, /^[a-p]{32}$/);
  ORIGIN = `chrome-extension://${extId}`;
  PANEL_URL = `${ORIGIN}/sidepanel/index.html`;
  const probePage = await context.newPage();
  cdpVersion = (await (await context.newCDPSession(probePage)).send('Browser.getVersion')).product;
  await probePage.close();
  panel = await openPanel();
});

after(async () => {
  try { await Promise.allSettled([...inflight.values()]); } catch { /* settled */ }
  try { await context?.close(); } catch { /* closed */ }
  try { await app?.close(); } catch { /* closed */ }
  try { ledger?.close(); } catch { /* closed */ }
  await sleep(500);
  if (run && fs.existsSync(path.join(run, '.sw054-owner'))) fs.rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-054 real secure MV3 extension in headless Chromium -> real loopback daemon -> restricted fixture process', () => {
  it('loads the secure build in a task-owned profile; native side panel is not exercised', async () => {
    assert.equal(context.serviceWorkers().length, 1);
    assert.equal(new URL(sw.url()).pathname, '/background.js');
    // SW-057 (B04 migration of two B02-era pins; same intent: the worker has no more reach than this secure variant needs).
    // Right after the worker appears every chrome.* API (chrome.runtime too) is still 'undefined' for ~80 ms, so an absence check made then is vacuous.
    // Wait for the extension bindings, then assert the live manifest, the actual scripting capability and the absence of everything outside the approved set.
    let ready = false;
    for (let i = 0; i < 200 && !ready; i += 1) { ready = await sw.evaluate(() => typeof chrome?.runtime?.getManifest === 'function').catch(() => false); if (!ready) await sleep(50); }
    assert.equal(ready, true, 'extension API bindings must be installed before capabilities are measured');
    const caps = await sw.evaluate(() => ({
      name: chrome.runtime.getManifest().name,
      permissions: [...chrome.runtime.getManifest().permissions].sort(),
      executeScript: typeof chrome.scripting?.executeScript,
      absent: Object.fromEntries(['storage', 'cookies', 'webRequest', 'debugger'].map((k) => [k, typeof chrome[k]])),
    }));
    assert.deepEqual(caps.permissions, ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel'], 'exactly the approved B04 permission set (not a subset, superset or substring)');
    assert.equal(caps.executeScript, 'function', 'scripting.executeScript exists because the manifest grants scripting');
    assert.deepEqual(caps.absent, { storage: 'undefined', cookies: 'undefined', webRequest: 'undefined', debugger: 'undefined' });
    const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    assert.equal(manifest.name, caps.name, 'the loaded extension is the built secure manifest');
    assert.notEqual(manifest.name, 'my-centcom M03 Walking Skeleton', 'this is the secure variant, not the default fixture extension');
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
    assert.equal('content_scripts' in manifest, false);
    console.log(`BROWSER=${cdpVersion} EXTENSION_ID=${extId} PANEL_LOADED_AS_EXTENSION_PAGE_NOT_NATIVE_SIDE_PANEL`);
  });

  it('pairs through the panel; the daemon sees the Chromium-generated extension Origin', async () => {
    const ch = authority.issuePairingChallenge(ORIGIN);
    secrets.pairCodes.push(ch.code);
    await panel.fill('#port', String(port)); await panel.fill('#challenge-id', ch.challengeId); await panel.fill('#pair-code', ch.code);
    assert.equal(await clickAndWait(panel, 'pair-btn'), `PAIRED 127.0.0.1:${port}`);
    assert.equal(await panel.inputValue('#pair-code'), '');
    assert.ok(secrets.bearer);
    principalId = rawQuery('SELECT principal_id p FROM principals WHERE exact_origin=? AND enabled=1', ORIGIN)[0].p;
    const pr = requests.find((r) => r.url === '/v1/pairing/complete');
    assert.deepEqual([pr.method, pr.origin, pr.hasAuth], ['POST', ORIGIN, false]);
    const exp = new Date(Date.now() + 3600_000);
    for (const o of ['op.stdin', 'op.stall', 'op.answer']) authority.grantOperation(principalId, PROJECT, P, o, 'read', exp); // trusted local operator composition; op.nogrant is deliberately not granted
  });

  it('COMPLETED RUN: panel prepare -> trusted approval proof -> approve -> restricted fixture runs -> status; exact bytes; correlated by run id', { timeout: 150000 }, async () => {
    const prompt = Array.from({ length: 10 }, () => NL('\n')).join('\n') + 'END';
    const before = captures().length;
    const prepared = await uiPrepare(panel, { op: 'op.stdin', prompt });
    assert.match(prepared, /^run\.\S+ AWAITING_USER_APPROVAL$/, prepared);
    const runId = runIdOf(prepared);
    assert.equal(await panel.inputValue('#prep-prompt'), '', 'the prompt is not kept in the page after it was handed to the worker');
    assert.equal(await panel.inputValue('#run-id'), runId);
    assert.equal(stateOf(runId), 'AWAITING_USER_APPROVAL');
    assert.equal(captures().length, before, 'no process exists before approval');
    const snap = rawQuery('SELECT prompt_sha256 h, prompt_bytes b FROM prompt_snapshots WHERE run_id=?', runId)[0];
    assert.deepEqual(snap, { h: sha(Buffer.from(prompt, 'utf8')), b: Buffer.byteLength(prompt, 'utf8') });

    assert.equal(await uiApprove(panel, runId), `${runId} QUEUED`);
    const seen = await uiPoll(panel, runId, ['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED']);
    assert.equal(seen[seen.length - 1], 'COMPLETED', seen.join('>'));

    const ev = ledger.getRunEvidence(runId);
    const m = /^FIXTURE_STDIN bytes=(\d+) sha256=([0-9a-f]{64}) file=(stdin-\d+\.bin) argvLen=(\d+) leak=(\d)$/.exec(ev.outcome.finalMessage);
    assert.ok(m, ev.outcome.finalMessage);
    assert.ok(fs.readFileSync(path.join(ctmp, m[3])).equals(Buffer.from(prompt, 'utf8')), 'the child received exactly the bytes typed into the panel');
    assert.equal(m[5], '0');
    assert.equal(ev.launch.inputTransport, 'STDIN'); assert.equal(ev.launch.executionIdentity, 'RESTRICTED_LOW_INTEGRITY'); assert.equal(ev.launch.promptSha256, snap.h);
    assert.equal(ev.outcome.processLaunched, true); assert.equal(ev.outcome.childTokenVerified, true); assert.equal(ev.outcome.treeTerminated, true);
    assert.equal(ev.git.before.status, 'OBSERVED'); assert.equal(ev.git.after.status, 'OBSERVED'); assert.equal(ev.git.after.clean, true);
    assert.deepEqual(ev.lifecycle.map((e) => e.state).slice(0, 4), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING']);
    // Chromium generated the Origin on EVERY daemon call this run needed (prepare, approve, status): none were set by the worker or the harness
    const mine = requests.filter((r) => r.url === '/v1/runs/prepare' || r.url.startsWith(`/v1/runs/${runId}`));
    assert.ok(mine.length >= 3);
    for (const r of mine) { assert.equal(r.method, 'POST'); assert.equal(r.origin, ORIGIN); assert.equal(r.hasAuth, true); }
    assert.equal(requests.filter((r) => r.method === 'GET' && r.url.startsWith('/v1/')).length, 0, 'the worker never uses an Origin-less GET');
  });

  it('RUNNING CANCEL: cancel from the panel is accepted (202), ends CANCELLED, the whole tree is gone by pid + creation time', { timeout: 150000 }, async () => {
    for (const f of fs.readdirSync(ctmp).filter((x) => x.startsWith('stallB-n'))) fs.rmSync(path.join(ctmp, f), { force: true });
    const prepared = await uiPrepare(panel, { op: 'op.stall', prompt: 'stall until the user cancels\n```\nfence\n```' });
    const runId = runIdOf(prepared);
    assert.equal(await uiApprove(panel, runId), `${runId} QUEUED`);
    const pids = await waitPids('stallB', 2);
    const before = identities(pids);
    await panel.fill('#cancel-reason', 'user pressed cancel');
    const c = await clickAndWait(panel, 'cancel-btn');
    assert.match(c, new RegExp(`^${runId.replace(/\./g, '\\.')} CANCEL_REQUESTED \\(accepted`), c);
    const seen = await uiPoll(panel, runId, ['CANCELLED', 'FAILED', 'UNKNOWN', 'COMPLETED']);
    assert.equal(seen[seen.length - 1], 'CANCELLED', seen.join('>'));
    const ev = ledger.getRunEvidence(runId);
    assert.equal(ev.outcome.treeTerminated, true);
    assert.ok(ev.lifecycle.map((e) => e.state).includes('CANCEL_REQUESTED'));
    await sleep(800);
    assert.deepEqual(survivors(before), [], 'no task process survives');
  });

  it('NEGATIVES through the real worker: each is refused and creates no process', { timeout: 150000 }, async () => {
    const procs = captures().length; const runs = runCount();
    const expectRefused = async (label, resultText, code) => { assert.equal(resultText, `FAILED ${code}`, label); };
    // ungranted (registered) operation
    await expectRefused('ungranted', await uiPrepare(panel, { op: 'op.nogrant', prompt: 'x' }), 'GRANT_DENIED');
    // unknown operation and unknown project
    await expectRefused('unknown op', await uiPrepare(panel, { op: 'op.unknown', prompt: 'x' }), 'GRANT_DENIED');
    await expectRefused('unknown project', await uiPrepare(panel, { op: 'op.answer', prompt: 'x', project: 'project.other' }), 'GRANT_DENIED');
    // argv operation: 16384 allowed, 16385 refused by the daemon (never truncated)
    await expectRefused('argv over 16384', await uiPrepare(panel, { op: 'op.answer', prompt: 'a'.repeat(16385) }), 'VALIDATION_FAILED');
    assert.equal(runCount(), runs, 'no intent was created by any refusal so far');
    // stdin operation: 32769 bytes is refused by the worker before the network; 32768 is accepted as a pending run
    const dispatchRequests = () => requests.filter(r => r.url === '/v1/runs/prepare').length;
    const reqsBefore = dispatchRequests();
    await expectRefused('stdin over 32768', await uiPrepare(panel, { op: 'op.stdin', prompt: exact(32769) }), 'INVALID_FIELD');
    assert.equal(dispatchRequests(), reqsBefore, 'the oversize prompt never reached the dispatch boundary (background status polls are independent)');
    const edge = await uiPrepare(panel, { op: 'op.stdin', prompt: exact(32768) });
    assert.match(edge, /AWAITING_USER_APPROVAL$/);
    const edgeRun = runIdOf(edge);
    assert.equal(rawQuery('SELECT prompt_bytes b FROM prompt_snapshots WHERE run_id=?', edgeRun)[0].b, 32768);
    // wrong approval code: refused, run stays pending, nothing queued
    await panel.fill('#run-id', edgeRun); await panel.fill('#approval-id', 'appr.wrong'); await panel.fill('#approval-code', 'WRONGCODE');
    const bad = await clickAndWait(panel, 'approve-btn');
    assert.match(bad, /^FAILED /, bad);
    assert.equal(stateOf(edgeRun), 'AWAITING_USER_APPROVAL');
    // revoked grant: approval is refused (the daemon re-authorizes against the CURRENT grant)
    const g = authority.authorizeLaunch(principalId, PROJECT, P, 'op.answer');
    const p2 = await uiPrepare(panel, { op: 'op.answer', prompt: 'will be revoked' });
    const revokedRun = runIdOf(p2);
    const a = authority.issueLocalApprovalChallenge({ principalId, runId: revokedRun }); secrets.approvalCodes.push(a.approvalCode); // issued while the grant is valid
    assert.equal(authority.revokeGrant(g.grantId), true);
    assert.throws(() => authority.issueLocalApprovalChallenge({ principalId, runId: revokedRun }), /APPROVAL_NOT_AUTHORIZED/, 'the trusted issuer itself refuses once the grant is revoked');
    await panel.fill('#run-id', revokedRun); await panel.fill('#approval-id', a.approvalId); await panel.fill('#approval-code', a.approvalCode);
    assert.match(await clickAndWait(panel, 'approve-btn'), /^FAILED /);
    assert.equal(stateOf(revokedRun), 'AWAITING_USER_APPROVAL');
    authority.grantOperation(principalId, PROJECT, P, 'op.answer', 'read', new Date(Date.now() + 3600_000));
    // a run belonging to a different principal is indistinguishable from an unknown run
    const O2 = 'chrome-extension://' + 'h'.repeat(32);
    const ch2 = authority.issuePairingChallenge(O2);
    const other = authority.completePairing(ch2.challengeId, ch2.code, O2);
    authority.grantOperation(other.principalId, PROJECT, P, 'op.answer', 'read', new Date(Date.now() + 3600_000));
    const foreign = coordinator.prepareIntent(other.principalId, { schemaVersion: 1, requestId: 'req.' + rid(), projectId: PROJECT, pluginId: P, operationId: 'op.answer', idempotencyKey: 'idem.' + rid(), params: { prompt: 'foreign' }, requestedAt: new Date().toISOString(), requiresUserApproval: true }).runId;
    await panel.fill('#run-id', foreign);
    assert.equal(await clickAndWait(panel, 'status-btn'), 'FAILED NOT_FOUND', 'a foreign principal run looks exactly like an unknown run');
    await panel.fill('#run-id', 'run.does-not-exist');
    assert.equal(await clickAndWait(panel, 'status-btn'), 'FAILED NOT_FOUND');
    assert.equal(captures().length, procs, 'no child process was created by any refused request');
  });

  it('forged sender: a query-variant page of the extension cannot drive the worker', async () => {
    const page = await context.newPage();
    await page.goto(`${PANEL_URL}?forged=1`, { waitUntil: 'load' });
    const reply = await page.evaluate(() => chrome.runtime.sendMessage({ type: 'GET_STATUS', runId: 'run.x' }).then((r) => { if (r && r.ok === false) delete r.diag; return r; }));
    assert.deepEqual(reply, { ok: false, code: 'SENDER_DENIED' });
    await page.close();
  });

  it('secrets and prompts never reach the page, console or request URLs; no visible browser window', async () => {
    const dom = await panel.evaluate(() => document.documentElement.innerText + ' ' + document.documentElement.outerHTML);
    const all = JSON.stringify(consoleLog) + dom + JSON.stringify(requests);
    for (const s of [secrets.bearer, ...secrets.approvalCodes, ...secrets.pairCodes]) assert.equal(all.includes(s), false, 'a secret leaked');
    assert.equal(all.includes('SW-054 browser prompt'), false, 'prompt text never appears in console, DOM or request URLs');
    assert.equal(requests.some((r) => /bearer|token|code=/i.test(r.url)), false);
    const windows = ownedChromeWindows().filter((p) => p.win !== 0);
    assert.deepEqual(windows, [], 'headless Chromium owns no visible main window');
  });

  it('daemon offline is reported truthfully and the session is not invented', async () => {
    await Promise.allSettled([...inflight.values()]);
    await app.close();
    await panel.fill('#run-id', 'run.any');
    assert.equal(await clickAndWait(panel, 'status-btn', 40000), 'FAILED DAEMON_UNREACHABLE');
  });
});
