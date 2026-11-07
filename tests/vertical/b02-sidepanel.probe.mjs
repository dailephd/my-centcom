import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { SqliteLedger, sha256Hex } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';
import { DiagnosticLog } from '../../apps/daemon/dist/storage/diagnosticLog.js';

/**
 * SW-036 secure extension control probe. Deliberately named .probe.mjs so npm test / test:vertical do not
 * run it concurrently with the fixture extension in apps/extension/dist. Run only after
 * `node apps/extension/scripts/build.mjs --secure`:
 *   node --test tests/vertical/b02-sidepanel.probe.mjs
 *
 * A Playwright click on the extension's own page proves the UI handler path. It is NOT a physical user
 * gesture, NOT production consent and NOT the native side panel action. Approval proofs come from the
 * trusted in-process C03 issuer, never from the browser.
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw037');
const extDist = path.join(root, 'apps', 'extension', 'dist');
process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(root, '.switchyard-dev', 'tools', 'browsers');

const inside = (child, parent) => path.resolve(child).toLowerCase().startsWith(path.resolve(parent).toLowerCase() + path.sep);
const PLUGIN = 'plugin.b02-neutral';
const OP = 'op.read';
const clock = { now: Date.now() };
const advance = (ms) => { clock.now += ms; };

let run, profileDir, dbFile, repoDir, context, sw, extId, ORIGIN, PANEL_URL, cdpVersion;
let ledger, authority, coordinator, app, port, grantId;
let decoy, decoyPort;
let seq = 0;
let closedBrowser = false;
const requests = []; // every HTTP request the daemon saw (raw)
const decoyHits = [];
const secrets = { bearer: undefined, approvalCodes: [], pairCodes: [] };
const consoleLog = [];
let decoyMode = 'garbage';

function ownedProcesses() {
  const script =
    `$p='${profileDir.replace(/'/g, "''")}'; ` +
    `$r=@(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($p) } | ` +
    `ForEach-Object { $w=0; try { $w=(Get-Process -Id $_.ProcessId -ErrorAction Stop).MainWindowHandle.ToInt64() } catch {}; [pscustomobject]@{pid=$_.ProcessId; win=$w} }); ` +
    `ConvertTo-Json -Compress -InputObject $r`;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    windowsHide: true, shell: false, timeout: 30000, maxBuffer: 256 * 1024, encoding: 'utf8',
    env: { ...process.env, TEMP: os.tmpdir(), TMP: os.tmpdir(), TMPDIR: os.tmpdir() },
  });
  const parsed = JSON.parse(out.trim() || '[]');
  return Array.isArray(parsed) ? parsed : [parsed];
}

const rawQuery = (sql, ...args) => {
  const db = new DatabaseSync(dbFile, { readOnly: true });
  try { return db.prepare(sql).all(...args).map((r) => ({ ...r })); } finally { db.close(); }
};
const events =(runId) => rawQuery('SELECT sequence_no n, state s, reason r FROM run_events WHERE run_id=? ORDER BY sequence_no', runId);
const states = (runId) => events(runId).map((e) => e.s);
const gapFree = (runId) => events(runId).every((e, i) => e.n === i + 1);
const stateOf = (runId) => rawQuery('SELECT lifecycle_state s FROM run_intents WHERE run_id=?', runId)[0]?.s;
const principalFor = (origin) => rawQuery('SELECT principal_id p FROM principals WHERE exact_origin=? AND enabled=1 ORDER BY rowid DESC LIMIT 1', origin)[0]?.p;

function httpCall(method, urlPath, { headers = {}, body, targetPort = port } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const h = { ...headers };
    if (payload !== undefined) { h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(payload); }
    const r = http.request({ host: '127.0.0.1', port: targetPort, path: urlPath, method, headers: h }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json; try { json = JSON.parse(text); } catch { /* not json */ }
        resolve({ status: resp.statusCode, headers: resp.headers, text, json });
      });
    });
    r.on('error', reject);
    if (payload !== undefined) r.write(payload);
    r.end();
  });
}

let daemonDiag;
async function startDaemon(listenPort = 0) {
  ledger = new SqliteLedger(dbFile);
  const catalog = createOperationCatalog([{ pluginId: PLUGIN, operationId: OP, effectClass: 'read', verified: true }]);
  authority = new PairedAuthority({ ledger, now: () => clock.now, resolveVerifiedOperationEffect: catalog.resolve });
  coordinator = new DurableIntentCoordinator(ledger, () => clock.now, authority);
  const recovered = coordinator.recoverOnStartup();
  daemonDiag = new DiagnosticLog(); // SW-062: memory-only here; the correlation assertion below joins the panel text to this log
  app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger, diag: daemonDiag } });
  app.addHook('onSend', async (req, _reply, payload) => {
    if (req.url === '/v1/pairing/complete' && typeof payload === 'string') {
      try { const j = JSON.parse(payload); if (j.bearerToken) secrets.bearer = j.bearerToken; } catch { /* error body */ }
    }
    return payload;
  });
  app.server.on('request', (req) => {
    requests.push({ method: req.method, url: req.url, origin: req.headers.origin, hasAuth: typeof req.headers.authorization === 'string' });
  });
  await app.listen({ host: '127.0.0.1', port: listenPort });
  port = app.server.address().port;
  return recovered;
}
async function stopDaemon() { try { await app.close(); } finally { ledger.close(); } }

function newRun(principalId, prompt = 'SW-036 probe task\n```\ncode\n```\n') {
  seq += 1;
  return coordinator.prepareIntent(principalId, {
    schemaVersion: 1, requestId: `req.${seq}`, projectId: 'project.sw036', pluginId: PLUGIN, operationId: OP,
    idempotencyKey: `idem.${seq}`, params: { prompt }, requestedAt: new Date(clock.now).toISOString(), requiresUserApproval: true,
  }).runId;
}
const issue = (principalId, runId) => {
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  secrets.approvalCodes.push(a.approvalCode);
  return a;
};

// ---- browser-side helpers ---------------------------------------------------------------------------------
async function openPanel(query = '') {
  const page = await context.newPage();
  page.on('console', (m) => consoleLog.push(m.text()));
  page.on('pageerror', (e) => consoleLog.push(String(e)));
  await page.goto(`${PANEL_URL}${query}`, { waitUntil: 'load' });
  return page;
}
const msg = (page, message) => page.evaluate((m) => chrome.runtime.sendMessage(m).then((r) => { if (r && r.ok === false) delete r.diag; return r; }), message);
const text = (page, id) => page.evaluate((i) => document.getElementById(i).textContent, id);

async function clickAndWait(page, buttonId, { dbl = false } = {}) {
  await page.evaluate(() => { document.getElementById('result').textContent = ''; });
  if (dbl) await page.dblclick(`#${buttonId}`); else await page.click(`#${buttonId}`);
  await page.waitForFunction(() => document.getElementById('result').textContent !== '', null, { timeout: 20000 });
  return (await text(page, 'result')).split('\n')[0]; // SW-062: line 1 is always `FAILED <CODE>` or the success line; the detail lines are asserted in the SW-062 suite
}
async function uiPair(page, { targetPort = port, challengeId, code }) {
  await page.fill('#port', String(targetPort));
  await page.fill('#challenge-id', challengeId);
  await page.fill('#pair-code', code);
  return clickAndWait(page, 'pair-btn');
}
async function pairFresh(page) {
  const ch = authority.issuePairingChallenge(ORIGIN);
  secrets.pairCodes.push(ch.code);
  return uiPair(page, { challengeId: ch.challengeId, code: ch.code });
}

const mark = () => requests.length;
const since = (m) => requests.slice(m);
const childHandles = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

describe('SW-036 B02-D secure extension control probe (real headless Chromium, real loopback daemon, real SQLite)', () => {
  const S = {};

  before(async () => {
    assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} before running this probe (got ${os.tmpdir()})`);
    const manifest = JSON.parse(fs.readFileSync(path.join(extDist, 'manifest.json'), 'utf8'));
    assert.equal(manifest.name, 'my-centcom Secure Control', 'build the secure extension first: node apps/extension/scripts/build.mjs --secure');

    run = path.join(SCRATCH, `run-${crypto.randomBytes(5).toString('hex')}`);
    fs.mkdirSync(run);
    fs.writeFileSync(path.join(run, '.sw037-owner'), 'owned by SW-037 b02-sidepanel.probe.mjs\n', { flag: 'wx' });
    profileDir = path.join(run, 'profile');
    fs.mkdirSync(profileDir);
    fs.mkdirSync(path.join(run, 'cache'));
    fs.mkdirSync(path.join(run, 'data'));
    repoDir = path.join(run, 'repo');
    fs.mkdirSync(repoDir);
    execFileSync('git', ['init', '--quiet'], { cwd: repoDir, windowsHide: true, shell: false, stdio: 'ignore' });
    dbFile = path.join(run, 'data', 'secure-ledger.db');

    await startDaemon(0);
    authority.registerApprovedProject('project.sw036', repoDir);

    // Scripted loopback server that is NOT the daemon: records what a mis-pinned worker would send it.
    decoy = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        decoyHits.push({ method: req.method, url: req.url, hasAuth: typeof req.headers.authorization === 'string', origin: req.headers.origin });
        if (decoyMode === 'redirect') { res.writeHead(302, { location: `http://127.0.0.1:${port}/health` }); return res.end(); }
        if (decoyMode === 'garbage') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('not json'); }
        if (decoyMode === 'badjson') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{broken'); }
        if (decoyMode === 'oversize') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ pad: 'x'.repeat(70000) })); }
        if (decoyMode === 'wrongorigin') {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ schemaVersion: 1, principalId: 'prin.evil', bearerToken: 'EVIL_TOKEN', pairedOrigin: `chrome-extension://${'b'.repeat(32)}`, expiresAt: new Date(Date.now() + 3600e3).toISOString() }));
        }
        res.writeHead(500); res.end();
      });
    });
    await new Promise((r) => decoy.listen(0, '127.0.0.1', r));
    decoyPort = decoy.address().port;

    const pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
    const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
    assert.ok(fs.existsSync(exe), 'project-local Chromium must be present (test must not skip)');
    context = await pw.chromium.launchPersistentContext(profileDir, {
      executablePath: exe,
      headless: false,
      env: { ...process.env, TEMP: os.tmpdir(), TMP: os.tmpdir(), TMPDIR: os.tmpdir() },
      args: [
        '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
        `--disk-cache-dir=${path.join(run, 'cache')}`,
        `--disable-extensions-except=${extDist}`, `--load-extension=${extDist}`,
      ],
    });
    sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 20000 }));
    extId = sw.url().split('/')[2];
    assert.match(extId, /^[a-p]{32}$/);
    ORIGIN = `chrome-extension://${extId}`;
    PANEL_URL = `${ORIGIN}/sidepanel/index.html`;
    const probePage = await context.newPage();
    const cdp = await context.newCDPSession(probePage);
    cdpVersion = (await cdp.send('Browser.getVersion')).product;
    await probePage.close();
  });

  after(async () => {
    try { if (!closedBrowser) await context?.close(); } catch { /* already closed */ }
    try { decoy?.close(); decoy?.closeAllConnections?.(); } catch { /* closed */ }
    try { await stopDaemon(); } catch { /* closed */ }
    if (run && inside(run, SCRATCH) && fs.existsSync(path.join(run, '.sw037-owner'))) {
      try { fs.rmSync(run, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch (e) { console.log('scratch not removed:', e.code); }
    }
  });

  it('loads exactly one service worker from the secure build and configures the supported side panel behavior', async () => {
    assert.equal(context.serviceWorkers().length, 1);
    assert.equal(new URL(sw.url()).pathname, '/background.js');
    // The native side panel is not automatable here; record what headless Chromium actually exposes.
    const sidePanel = await sw.evaluate(async () => (typeof chrome.sidePanel === 'undefined'
      ? 'API_UNAVAILABLE_IN_HEADLESS'
      : JSON.stringify(await chrome.sidePanel.getPanelBehavior())));
    console.log(`SIDE_PANEL_API=${sidePanel}`);
    if (sidePanel !== 'API_UNAVAILABLE_IN_HEADLESS') assert.equal(JSON.parse(sidePanel).openPanelOnActionClick, false);
    // SW-056 (B04 migration of a B02-era API ceiling, same intent: the worker has no more reach than this variant needs).
    // B02 asserted storage/tabs/scripting were ALL 'undefined'. Measured in SW-056: right after the worker appears every chrome.* API (chrome.runtime too) is still
    // 'undefined' for ~80 ms before the bindings install, so that assertion passed VACUOUSLY and failed intermittently (1 run in 4) once tabs/scripting became
    // legitimately granted for B04 selected-text capture. Now: wait for the bindings, then assert the live manifest's exact permissions and that every
    // privileged API outside them is genuinely absent.
    let ready = false;
    for (let i = 0; i < 200 && !ready; i += 1) {
      ready = await sw.evaluate(() => typeof chrome?.runtime?.getManifest === 'function').catch(() => false);
      if (!ready) await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(ready, true, 'extension API bindings must be installed before capabilities are measured');
    const caps = await sw.evaluate(() => ({
      permissions: [...chrome.runtime.getManifest().permissions].sort(),
      host: chrome.runtime.getManifest().host_permissions,
      executeScript: typeof chrome.scripting?.executeScript,
      tabsGet: typeof chrome.tabs?.get,
      absent: Object.fromEntries(['storage', 'cookies', 'webRequest', 'debugger', 'history', 'downloads', 'declarativeNetRequest', 'tabCapture'].map((k) => [k, typeof chrome[k]])),
    }));
    assert.deepEqual(caps.permissions, ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    assert.deepEqual(caps.host, ['http://127.0.0.1/*']);
    assert.deepEqual([caps.executeScript, caps.tabsGet], ['function', 'function'], 'scripting.executeScript and tabs.get are present only because the manifest grants them');
    assert.deepEqual(caps.absent, { storage: 'undefined', cookies: 'undefined', webRequest: 'undefined', debugger: 'undefined', history: 'undefined', downloads: 'undefined', declarativeNetRequest: 'undefined', tabCapture: 'undefined' });
    console.log(`BROWSER_VERSION=${cdpVersion} EXTENSION_ID=${extId} NATIVE_SIDE_PANEL_ACTION_NOT_VERIFIED`);
  });

  it('POSITIVE CHAIN: pair -> status -> approve -> QUEUED -> cancel -> CANCELLED, then daemon restart keeps exact state', { timeout: 120000 }, async () => {
    const handlesBefore = childHandles();
    const page = await openPanel();
    S.panel = page;

    // pair (explicit panel click; code issued by the trusted in-process authority)
    const ch = authority.issuePairingChallenge(ORIGIN);
    secrets.pairCodes.push(ch.code);
    S.firstChallenge = { challengeId: ch.challengeId, code: ch.code };
    assert.equal(await uiPair(page, S.firstChallenge), `PAIRED 127.0.0.1:${port}`);
    assert.equal(await page.inputValue('#pair-code'), '', 'one-time code is not retained in the page');
    assert.ok(secrets.bearer, 'harness captured the bearer from the daemon response');
    S.principal = principalFor(ORIGIN);
    assert.ok(S.principal);
    assert.deepEqual(
      rawQuery('SELECT exact_origin o, token_sha256 t, enabled e FROM principals WHERE principal_id=?', S.principal),
      [{ o: ORIGIN, t: sha256Hex(secrets.bearer), e: 1 }]
    );
    const pairReq = requests.find((r) => r.url === '/v1/pairing/complete');
    assert.equal(pairReq.origin, ORIGIN, 'worker request carried the exact extension Origin');
    assert.equal(pairReq.hasAuth, false, 'pairing sends no bearer');

    // trusted setup: stored grant and a pending run (through the real coordinator)
    grantId = authority.grantOperation(S.principal, 'project.sw036', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
    S.runA = newRun(S.principal);
    assert.deepEqual(states(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL']);

    // status: the worker's POST /v1/runs/:id/status; the Origin below is generated by Chromium, never set by the worker or harness
    await page.fill('#run-id', S.runA);
    const status = async (expected) => {
      const m = mark();
      const evBefore = events(S.runA).length;
      assert.equal(await clickAndWait(page, 'status-btn'), `${S.runA} ${expected}`);
      const rq = since(m).filter((r) => r.url.startsWith('/v1/'));
      assert.equal(rq.length, 1, 'exactly one daemon request per status click');
      assert.deepEqual([rq[0].method, rq[0].url, rq[0].origin, rq[0].hasAuth], ['POST', `/v1/runs/${S.runA}/status`, ORIGIN, true]);
      assert.equal(events(S.runA).length, evBefore, 'status wrote no event');
      assert.equal(stateOf(S.runA), expected);
    };
    S.status = status;
    await status('AWAITING_USER_APPROVAL');

    // approve with an independently issued one-time proof
    const a = issue(S.principal, S.runA);
    await page.fill('#approval-id', a.approvalId);
    await page.fill('#approval-code', a.approvalCode);
    assert.equal(await clickAndWait(page, 'approve-btn'), `${S.runA} QUEUED`);
    assert.equal(await page.inputValue('#approval-code'), '', 'one-time proof is not retained in the page');
    assert.deepEqual(states(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);
    assert.equal(events(S.runA).at(-1).r, 'TRUSTED_LOCAL_CHALLENGE');
    assert.ok(rawQuery('SELECT consumed_at c FROM approval_challenges WHERE approval_id=?', a.approvalId)[0].c, 'proof consumed in SQLite');
    const approveReq = requests.filter((r) => r.url === `/v1/runs/${S.runA}/approve`).at(-1);
    assert.deepEqual([approveReq.method, approveReq.origin, approveReq.hasAuth], ['POST', ORIGIN, true]);
    await status('QUEUED');

    // cancel
    await page.fill('#cancel-reason', 'probe: user cancels queued run');
    assert.equal(await clickAndWait(page, 'cancel-btn'), `${S.runA} CANCELLED`);
    assert.deepEqual(states(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
    assert.ok(gapFree(S.runA));
    assert.equal(rawQuery('SELECT COUNT(*) n FROM run_events WHERE run_id=?', S.runA)[0].n, 5);
    await status('CANCELLED');

    // no agent or child process was started by any of this
    assert.equal(childHandles(), handlesBefore, 'no ProcessWrap handle was created by secure HTTP handling');

    // unreachable daemon is reported, not hidden; then restart on the same port keeps durable state and the paired session
    const pinnedPort = port;
    await stopDaemon();
    assert.equal(await clickAndWait(page, 'cancel-btn'), 'FAILED DAEMON_UNREACHABLE');
    const recovered = await startDaemon(pinnedPort);
    assert.equal(port, pinnedPort);
    assert.equal(recovered, 0);
    // same bearer, same pinned port, restarted ledger: the repeated cancel is a durable no-op duplicate
    assert.equal(await clickAndWait(page, 'cancel-btn'), `${S.runA} CANCELLED (duplicate, no new event)`);
    await status('CANCELLED'); // status over the restarted daemon, same pinned port and bearer
    assert.deepEqual(states(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
    assert.equal(stateOf(S.runA), 'CANCELLED');
    // the worker never issued a GET: every /v1/runs request it made was a POST
    assert.equal(requests.filter((r) => r.method === 'GET' && r.url.startsWith('/v1/')).length, 0);
  });

  it('SENDER: iframe, query-variant, non-panel and web-page contexts cannot drive the worker; the session survives', async () => {
    const page = S.panel;
    const before = mark();
    // cross-frame: the panel page embedded in an iframe is not the top-level panel
    await page.evaluate((u) => new Promise((resolve) => {
      const f = document.createElement('iframe'); f.id = 'probe-frame'; f.src = u; f.onload = () => resolve(); document.body.appendChild(f);
    }), PANEL_URL);
    const frame = page.frames().find((f) => f !== page.mainFrame() && f.url() === PANEL_URL);
    assert.ok(frame, 'iframe context exists');
    assert.deepEqual(await frame.evaluate(() => chrome.runtime.sendMessage({ type: 'DISCONNECT' }).then((r) => { if (r && r.ok === false) delete r.diag; return r; })), { ok: false, code: 'SENDER_DENIED' });
    assert.deepEqual(await frame.evaluate((r) => chrome.runtime.sendMessage({ type: 'GET_STATUS', runId: r }).then((x) => { if (x && x.ok === false) delete x.diag; return x; }), S.runA), { ok: false, code: 'SENDER_DENIED' });

    // same extension, same page, different URL (query) -> denied
    const variant = await openPanel('?x=1');
    assert.deepEqual(await msg(variant, { type: 'DISCONNECT' }), { ok: false, code: 'SENDER_DENIED' });
    await variant.close();

    // an ordinary web page on loopback cannot reach the extension at all
    const web = await context.newPage();
    await web.goto(`http://127.0.0.1:${port}/health`);
    const reach = await web.evaluate((id) => new Promise((resolve) => {
      if (typeof chrome === 'undefined' || !chrome.runtime || typeof chrome.runtime.sendMessage !== 'function') return resolve('NO_RUNTIME_API');
      try { chrome.runtime.sendMessage(id, { type: 'DISCONNECT' }, (r) => resolve(r === undefined ? 'NO_RESPONSE' : 'RESPONDED')); } catch (e) { resolve('THREW'); }
    }), extId);
    assert.notEqual(reach, 'RESPONDED');
    await web.close();

    assert.equal(since(before).filter((r) => r.url.startsWith('/v1/')).length, 0, 'denied senders caused no daemon request');
    await page.fill('#run-id', S.runA);
    assert.equal(await clickAndWait(page, 'cancel-btn'), `${S.runA} CANCELLED (duplicate, no new event)`, 'the paired session is intact');
  });

  it('INPUT: malformed, oversize, forged-flag and altered-port messages are refused before any network access', async () => {
    const before = mark();
    const long = (n) => 'a'.repeat(n);
    const bad = [
      null, 'PAIR', [], {}, { type: 'NOPE' }, { type: 'GET_STATUS' }, { type: 'GET_STATUS', runId: 'a/b' }, { type: 'GET_STATUS', runId: long(129) },
      { type: 'GET_STATUS', runId: S.runA, port: decoyPort }, { type: 'GET_STATUS', runId: S.runA, endpoint: `http://127.0.0.1:${decoyPort}` },
      { type: 'PAIR', port: '1234', challengeId: 'chal.a', code: 'c' }, { type: 'PAIR', port: 0, challengeId: 'chal.a', code: 'c' },
      { type: 'PAIR', port: 70000, challengeId: 'chal.a', code: 'c' }, { type: 'PAIR', port: 1.5, challengeId: 'chal.a', code: 'c' },
      { type: 'APPROVE', runId: S.runA, approvalId: 'appr.1', approvalCode: 'c', approved: true },
      { type: 'APPROVE', runId: S.runA, approvalId: 'appr.1', approvalCode: 'c', userGesture: true },
      { type: 'APPROVE', runId: S.runA, approvalId: 'appr.1', approvalCode: long(129) },
      { type: 'CANCEL', runId: S.runA, reason: long(129) }, { type: 'CANCEL', runId: S.runA, reason: '' },
    ];
    for (const m of bad) { const r = await msg(S.panel, m); assert.equal(r.ok, false); assert.ok(['INVALID_REQUEST', 'INVALID_FIELD'].includes(r.code), JSON.stringify(m)?.slice(0, 60)); }
    // panel-level port validation never even sends a message
    await S.panel.fill('#port', 'abc');
    await S.panel.click('#pair-btn');
    assert.equal((await text(S.panel, 'conn-status')).split('\n')[0], 'FAILED INVALID_FIELD');
    assert.equal(since(before).length, 0);
    assert.equal(decoyHits.length, 0);
  });

  it('PAIRING NEGATIVES: foreign-origin, reused, expired and unreachable pairing fail closed and leave no session or principal', async () => {
    const page = S.panel;
    const principalsBefore = rawQuery('SELECT COUNT(*) n FROM principals')[0].n;

    // reused (already consumed) proof
    assert.equal(await uiPair(page, S.firstChallenge), 'FAILED PAIRING_DENIED');
    {
      // SW-062 REAL-BROWSER correlation continuity: the id shown in the panel is the id the daemon logged, with the precise PRIVATE reason.
      const full = await text(page, 'conn-status');
      const corr = /Correlation id: (corr\.[A-Za-z0-9_-]+)/.exec(full)?.[1];
      assert.ok(corr, full);
      assert.match(full, /Next: Issue a new code in the operator console/);
      const ev = daemonDiag.recent(100, corr);
      assert.ok(ev.some((e) => e.event === 'PAIRING_DENIED' && e.meta?.internalReason === 'USED'), JSON.stringify(ev));
      assert.equal(full.includes('USED'), false, 'the panel never reveals WHY pairing was refused');
    }
    assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: S.runA }), { ok: false, code: 'NOT_PAIRED' }, 'failed re-pair erased the old session');

    // challenge bound to a different extension origin
    const other = authority.issuePairingChallenge(`chrome-extension://${'c'.repeat(32)}`);
    assert.equal(await uiPair(page, { challengeId: other.challengeId, code: other.code }), 'FAILED PAIRING_DENIED');

    // expired challenge
    const stale = authority.issuePairingChallenge(ORIGIN);
    advance(121_000);
    assert.equal(await uiPair(page, { challengeId: stale.challengeId, code: stale.code }), 'FAILED PAIRING_DENIED');

    // wrong code for a live challenge
    const live = authority.issuePairingChallenge(ORIGIN);
    assert.equal(await uiPair(page, { challengeId: live.challengeId, code: 'WRONGCODE12345678' }), 'FAILED PAIRING_DENIED');

    // closed port
    const closed = await new Promise((resolve) => { const s = http.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });
    assert.equal(await uiPair(page, { targetPort: closed, challengeId: live.challengeId, code: live.code }), 'FAILED DAEMON_UNREACHABLE');

    assert.equal(rawQuery('SELECT COUNT(*) n FROM principals')[0].n, principalsBefore, 'no principal was created');
    assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: S.runA }), { ok: false, code: 'NOT_PAIRED' });
  });

  it('ENDPOINT PINNING: redirect, garbage, oversize and foreign-origin pairing replies are rejected; no bearer is ever sent to another port', async () => {
    const page = S.panel;
    const live = authority.issuePairingChallenge(ORIGIN);
    const before = mark();
    for (const [mode, expected] of [['redirect', 'FAILED DAEMON_UNREACHABLE'], ['garbage', 'FAILED UNEXPECTED_RESPONSE'], ['badjson', 'FAILED UNEXPECTED_RESPONSE'],
      ['oversize', 'FAILED UNEXPECTED_RESPONSE'], ['wrongorigin', 'FAILED UNEXPECTED_RESPONSE']]) {
      decoyMode = mode;
      assert.equal(await uiPair(page, { targetPort: decoyPort, challengeId: live.challengeId, code: live.code }), expected, mode);
      assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: S.runA }), { ok: false, code: 'NOT_PAIRED' }, mode);
    }
    assert.ok(decoyHits.length >= 5);
    assert.ok(decoyHits.every((h) => h.hasAuth === false && h.method === 'POST' && h.url === '/v1/pairing/complete'), 'the decoy only ever saw an unauthenticated pairing POST');
    assert.equal(since(before).length, 0, 'the redirect target on the real daemon was never requested');

    // pair for real, then mis-pin to the decoy: the old bearer must not travel
    assert.equal(await pairFresh(page), `PAIRED 127.0.0.1:${port}`);
    S.principal = principalFor(ORIGIN);
    decoyHits.length = 0;
    decoyMode = 'garbage';
    const again = authority.issuePairingChallenge(ORIGIN);
    assert.equal(await uiPair(page, { targetPort: decoyPort, challengeId: again.challengeId, code: again.code }), 'FAILED UNEXPECTED_RESPONSE');
    assert.ok(decoyHits.length >= 1 && decoyHits.every((h) => !h.hasAuth), 'no Authorization header reached the altered endpoint');
    assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: S.runA }), { ok: false, code: 'NOT_PAIRED' });
    assert.equal(await pairFresh(page), `PAIRED 127.0.0.1:${port}`);
    S.principal = principalFor(ORIGIN);
    grantId = authority.grantOperation(S.principal, 'project.sw036', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
  });

  it('RUN NEGATIVES: foreign == unknown, bad/foreign/replayed/expired proofs, revoked grant, canceled run: no unintended events', async () => {
    const page = S.panel;
    const events0 = (id) => events(id).length;

    // second principal (different valid extension origin) owns a run the first one must not see
    const O2 = `chrome-extension://${'d'.repeat(32)}`;
    const c2 = authority.issuePairingChallenge(O2);
    const p2 = await httpCall('POST', '/v1/pairing/complete', { headers: { origin: O2 }, body: { schemaVersion: 1, challengeId: c2.challengeId, code: c2.code } });
    assert.equal(p2.status, 200);
    const foreignRun = newRun(principalFor(O2));
    const unknownRun = `run.${'0'.repeat(32)}`;
    const foreign = await msg(page, { type: 'CANCEL', runId: foreignRun, reason: 'not mine' });
    const unknown = await msg(page, { type: 'CANCEL', runId: unknownRun, reason: 'not mine' });
    assert.deepEqual(foreign, { ok: false, code: 'NOT_FOUND' });
    assert.deepEqual(foreign, unknown, 'foreign run is indistinguishable from unknown');
    const fa = authority.grantOperation(principalFor(O2), 'project.sw036', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
    assert.ok(fa);
    const fProof = issue(principalFor(O2), foreignRun);
    assert.deepEqual(await msg(page, { type: 'APPROVE', runId: foreignRun, approvalId: fProof.approvalId, approvalCode: fProof.approvalCode }), { ok: false, code: 'NOT_FOUND' });
    assert.deepEqual(await msg(page, { type: 'CANCEL', runId: foreignRun, reason: 'not mine' }), { ok: false, code: 'NOT_FOUND' });
    assert.deepEqual(states(foreignRun), ['CREATED', 'AWAITING_USER_APPROVAL']);

    // bad, then good, then replayed proof
    const runB = newRun(S.principal);
    const pB = issue(S.principal, runB);
    const flipped = pB.approvalCode.slice(0, -1) + (pB.approvalCode.endsWith('A') ? 'B' : 'A');
    assert.deepEqual(await msg(page, { type: 'APPROVE', runId: runB, approvalId: pB.approvalId, approvalCode: flipped }), { ok: false, code: 'APPROVAL_DENIED' });
    assert.deepEqual(states(runB), ['CREATED', 'AWAITING_USER_APPROVAL']);
    const ok1 = await msg(page, { type: 'APPROVE', runId: runB, approvalId: pB.approvalId, approvalCode: pB.approvalCode });
    assert.deepEqual([ok1.ok, ok1.lifecycleState, ok1.duplicate], [true, 'QUEUED', false]);
    const replay = await msg(page, { type: 'APPROVE', runId: runB, approvalId: pB.approvalId, approvalCode: pB.approvalCode });
    assert.deepEqual([replay.ok, replay.lifecycleState, replay.duplicate], [true, 'QUEUED', true]);
    assert.deepEqual(states(runB), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED'], 'replay added no event');

    // proof issued for another run
    const runC = newRun(S.principal); const runD = newRun(S.principal);
    const pC = issue(S.principal, runC);
    assert.deepEqual(await msg(page, { type: 'APPROVE', runId: runD, approvalId: pC.approvalId, approvalCode: pC.approvalCode }), { ok: false, code: 'APPROVAL_DENIED' });
    assert.equal(events0(runD), 2);

    // expired proof
    const pD = issue(S.principal, runD);
    advance(61_000);
    assert.deepEqual(await msg(page, { type: 'APPROVE', runId: runD, approvalId: pD.approvalId, approvalCode: pD.approvalCode }), { ok: false, code: 'APPROVAL_DENIED' });
    assert.equal(events0(runD), 2);

    // revoked grant: approval refused, owner can still cancel
    const runE = newRun(S.principal);
    const pE = issue(S.principal, runE);
    assert.equal(authority.revokeGrant(grantId), true);
    const revoked = await msg(page, { type: 'APPROVE', runId: runE, approvalId: pE.approvalId, approvalCode: pE.approvalCode });
    assert.equal(revoked.ok, false);
    assert.ok(['APPROVAL_DENIED', 'GRANT_DENIED', 'DENIED'].includes(revoked.code), revoked.code);
    assert.deepEqual(states(runE), ['CREATED', 'AWAITING_USER_APPROVAL']);
    const cancelE = await msg(page, { type: 'CANCEL', runId: runE, reason: 'grant revoked, cancel still allowed' });
    assert.deepEqual([cancelE.ok, cancelE.lifecycleState], [true, 'CANCELLED']);
    grantId = authority.grantOperation(S.principal, 'project.sw036', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));

    // canceled run cannot be approved; second cancel is a no-op duplicate
    const runF = newRun(S.principal);
    const pF = issue(S.principal, runF);
    const cancelF = await msg(page, { type: 'CANCEL', runId: runF, reason: 'cancel before approve' });
    assert.equal(cancelF.ok, true);
    const lateApprove = await msg(page, { type: 'APPROVE', runId: runF, approvalId: pF.approvalId, approvalCode: pF.approvalCode });
    assert.equal(lateApprove.ok, false);
    assert.equal(lateApprove.code, 'STATE_CONFLICT');
    const cancelAgain = await msg(page, { type: 'CANCEL', runId: runF, reason: 'again' });
    assert.deepEqual([cancelAgain.ok, cancelAgain.duplicate], [true, true]);
    assert.deepEqual(states(runF), ['CREATED', 'AWAITING_USER_APPROVAL', 'CANCELLED']);
    for (const r of [runB, runC, runD, runE, runF, foreignRun]) assert.ok(gapFree(r), r);
  });

  it('DOUBLE CLICK / CONCURRENCY: two quick clicks or two concurrent messages produce exactly one decision event', { timeout: 120000 }, async () => {
    const page = S.panel;
    const runG = newRun(S.principal);
    const pG = issue(S.principal, runG);
    await page.fill('#run-id', runG);
    await page.fill('#approval-id', pG.approvalId);
    await page.fill('#approval-code', pG.approvalCode);
    assert.equal(await clickAndWait(page, 'approve-btn', { dbl: true }), `${runG} QUEUED`);
    assert.deepEqual(states(runG), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);
    await page.fill('#cancel-reason', 'double click cancel');
    assert.equal(await clickAndWait(page, 'cancel-btn', { dbl: true }), `${runG} CANCELLED`);
    assert.deepEqual(states(runG), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);

    const runH = newRun(S.principal);
    const pH = issue(S.principal, runH);
    const both = await page.evaluate(([r, id, code]) => Promise.all([
      chrome.runtime.sendMessage({ type: 'APPROVE', runId: r, approvalId: id, approvalCode: code }),
      chrome.runtime.sendMessage({ type: 'APPROVE', runId: r, approvalId: id, approvalCode: code }),
    ]), [runH, pH.approvalId, pH.approvalCode]);
    assert.equal(both.filter((x) => x.ok === true).length, 1);
    assert.deepEqual(both.filter((x) => x.ok !== true).map(({ diag, ...x }) => x), [{ ok: false, code: 'BUSY' }]);
    assert.deepEqual(states(runH), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);
  });

  it('STATUS POST: repeatable and read-only; foreign equals unknown; own status survives grant revocation; no GET from the worker', async () => {
    const page = S.panel;
    const runS = newRun(S.principal); // runs created before the re-pair belong to the earlier principal
    assert.ok((await msg(page, { type: 'GET_STATUS', runId: runS })).ok, 'session still paired at this point');
    assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: S.runA }), { ok: false, code: 'NOT_FOUND' }, 'the earlier principal\'s run is not visible to the re-paired one');

    // a second principal's run is indistinguishable from an unknown run
    const O2 = `chrome-extension://${'d'.repeat(32)}`;
    const c2 = authority.issuePairingChallenge(O2);
    const p2 = await httpCall('POST', '/v1/pairing/complete', { headers: { origin: O2 }, body: { schemaVersion: 1, challengeId: c2.challengeId, code: c2.code } });
    assert.equal(p2.status, 200);
    const foreignRun = newRun(principalFor(O2));
    const foreign = await msg(page, { type: 'GET_STATUS', runId: foreignRun });
    const unknown = await msg(page, { type: 'GET_STATUS', runId: `run.${'0'.repeat(32)}` });
    assert.deepEqual(foreign, { ok: false, code: 'NOT_FOUND' });
    assert.deepEqual(foreign, unknown);

    // repeated status of a pending run changes nothing at all in the ledger
    const snapshot = () => JSON.stringify(['run_intents', 'run_events', 'approval_challenges', 'grants', 'principals'].map((t) => rawQuery(`SELECT * FROM ${t} ORDER BY rowid`)));
    const before = snapshot();
    const m = mark();
    for (let i = 0; i < 5; i += 1) {
      const r = await msg(page, { type: 'GET_STATUS', runId: runS });
      assert.deepEqual([r.ok, r.type, r.runId, r.lifecycleState], [true, 'STATUS', runS, 'AWAITING_USER_APPROVAL']);
      assert.equal(JSON.stringify(r).includes('SW-036 probe task'), false, 'status reply carries no prompt');
    }
    assert.equal(snapshot(), before, 'five status calls wrote nothing');
    const calls = since(m).filter((r) => r.url.startsWith('/v1/'));
    assert.equal(calls.length, 5);
    assert.ok(calls.every((r) => r.method === 'POST' && r.url === `/v1/runs/${runS}/status` && r.origin === ORIGIN && r.hasAuth));

    // revoking the grant does not hide the original principal's own run (same semantics as the preserved GET)
    assert.equal(authority.revokeGrant(grantId), true);
    assert.equal((await msg(page, { type: 'GET_STATUS', runId: runS })).lifecycleState, 'AWAITING_USER_APPROVAL');
    grantId = authority.grantOperation(S.principal, 'project.sw036', PLUGIN, OP, 'read', new Date(clock.now + 3600e3));
    assert.equal(snapshot().length > 0, true);
    assert.equal(requests.filter((r) => r.method === 'GET' && r.url.startsWith('/v1/')).length, 0, 'the worker never issued a GET');
    console.log('STATUS_POST_BROWSER_ORIGIN_ACCEPTED');
  });

  it('REVOKED PRINCIPAL: the next call is UNAUTHENTICATED and the worker drops its session', async () => {
    const page = S.panel;
    const runR = newRun(S.principal);
    assert.equal(authority.revokePrincipal(S.principal), true);
    assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: runR }), { ok: false, code: 'UNAUTHENTICATED' });
    assert.deepEqual(await msg(page, { type: 'GET_STATUS', runId: runR }), { ok: false, code: 'NOT_PAIRED' });
    assert.deepEqual(await msg(page, { type: 'CANCEL', runId: runR, reason: 'revoked caller' }), { ok: false, code: 'NOT_PAIRED' });
    assert.deepEqual(states(runR), ['CREATED', 'AWAITING_USER_APPROVAL'], 'a revoked principal changed nothing');
    assert.deepEqual(await msg(page, { type: 'CANCEL', runId: runR, reason: 'revoked caller' }), { ok: false, code: 'NOT_PAIRED' });
    assert.deepEqual(await msg(page, { type: 'DISCONNECT' }), { ok: true, type: 'DISCONNECTED' });
  });

  it('SECRET HYGIENE, NO CHATGPT, NO AGENT, CLEAN BROWSER SHUTDOWN', { timeout: 120000 }, async () => {
    const page = S.panel;
    assert.ok(secrets.bearer && secrets.approvalCodes.length >= 6);
    const needles = [secrets.bearer, ...secrets.approvalCodes, ...secrets.pairCodes];

    // page-visible surface
    const dom = await page.evaluate(() => ({
      html: document.documentElement.outerHTML,
      values: [...document.querySelectorAll('input')].map((i) => i.value),
      local: JSON.stringify({ ...localStorage }), session: JSON.stringify({ ...sessionStorage }),
    }));
    const idb = await page.evaluate(async () => (indexedDB.databases ? (await indexedDB.databases()).length : 0));
    assert.equal(idb, 0);
    const surface = JSON.stringify([dom, consoleLog]);
    for (const n of needles) assert.equal(surface.includes(n), false, 'secret leaked into page surface or console');
    assert.equal(surface.includes('SW-036 probe task'), false, 'the run prompt never reaches the panel');
    assert.deepEqual(await sw.evaluate(() => typeof chrome.storage), 'undefined');
    const cookies = await context.cookies();
    assert.equal(cookies.length, 0);

    // only extension pages and loopback were ever used; no ChatGPT, and every daemon request came from this extension
    for (const p of context.pages()) assert.ok(p.url().startsWith('chrome-extension://') || p.url().startsWith('http://127.0.0.1:') || p.url() === 'about:blank', p.url());
    assert.equal(requests.filter((r) => r.origin !== undefined && r.origin !== ORIGIN && !r.url.startsWith('/v1/pairing')).length, 0);
    // /health and /favicon.ico come only from the harness's own loopback web page in the SENDER test
    assert.ok(requests.every((r) => r.url === '/health' || r.url === '/favicon.ico' || r.url.startsWith('/v1/')));

    // owned browser processes exist now, and are accounted for after close
    const live = ownedProcesses();
    assert.ok(live.length >= 1, 'owned browser processes are identifiable');
    const withWindow = live.filter((p) => p.win !== 0).length;
    console.log(`OWNED_BROWSER_PROCESSES=${live.length} WITH_MAIN_WINDOW_HANDLE=${withWindow}`);
    await context.close();
    closedBrowser = true;
    await new Promise((r) => setTimeout(r, 3000));
    assert.equal(ownedProcesses().length, 0, 'no owned browser process survives');

    // on-disk surface after the browser released its files: database and entire profile
    const dbBytes = fs.readFileSync(dbFile);
    for (const n of needles) assert.equal(dbBytes.includes(Buffer.from(n)), false, 'secret stored in SQLite');
    let scanned = 0; let unreadable = 0;
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) { walk(full); continue; }
        try {
          if (fs.statSync(full).size > 64 * 1024 * 1024) continue;
          const buf = fs.readFileSync(full); scanned += 1;
          for (const n of needles) assert.equal(buf.includes(Buffer.from(n)), false, `secret found in profile file ${e.name}`);
        } catch (err) { if (err.code === 'ERR_ASSERTION') throw err; unreadable += 1; }
      }
    };
    walk(run);
    console.log(`PROFILE_FILES_SCANNED=${scanned} UNREADABLE=${unreadable}`);
    assert.ok(scanned > 10);

    // the daemon never reached a process-launching code path (also covered statically by the b02 contract suites)
    const dist = path.join(root, 'apps', 'daemon', 'dist');
    for (const f of ['transports/http/secureRoutes.js', 'runs/durableIntentCoordinator.js', 'projects/pairedAuthority.js']) {
      assert.equal(/child_process|spawn\(|execFile/.test(fs.readFileSync(path.join(dist, f), 'utf8')), false, f);
    }
  });
});
