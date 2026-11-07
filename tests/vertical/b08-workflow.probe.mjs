import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { RETURN_PAGE_TEXT, startReturnPageServer } from '../fixtures/b05ReturnPage.mjs';

/**
 * SW-062 probe (named .probe.mjs: NOT part of npm test; run explicitly after `npm run build`):  node --test tests/vertical/b08-workflow.probe.mjs
 *
 * REAL: project-local Chromium 141 (headless=new, no visible window), the SECURE extension build (one extra loopback test origin), its real worker and the
 * NEW one-click panel, the real compiled startSecureDaemon in its own process (tests/fixtures/b04SecureStartupFixture.mjs: restricted Job supervisor running
 * the digest-pinned deterministic fixture CLI), real SQLite, real DPAPI sealing of captures.
 * NOT REAL: the toolbar gesture (Playwright cannot click the browser toolbar; the panel's "Capture selection" fallback is used), the native side panel (the
 * panel is opened as an extension page), the native bootstrap host (it is not registered in this Chromium: the probe asserts the REPAIR state that produces,
 * then uses the diagnostic manual pairing), chatgpt.com and its real editor (a synthetic page with a textarea and a ProseMirror-LIKE composer).
 */

const root = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw062b', 'probe');
const DATA_PARENT = path.join(root, '.switchyard-data', 'sw062b');
const FIXTURE_SRC = path.join(root, 'tests', 'fixtures', 'b05SecureReturnFixture.mjs');
const BOOTSTRAP = path.join(root, 'tests', 'fixtures', 'b04SecureStartupFixture.mjs');
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = path.join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const P = 'plugin.sw062b';
const PROJECT = 'project.sw062b';
const EXPECTED = RETURN_PAGE_TEXT + '\n';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => crypto.randomBytes(5).toString('hex');
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const freePort = () => new Promise((resolve) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });

let run, dataRoot, dbFile, port, daemon, pageServer, pagePort, context, panel, extId, pw;
const procs = new Set();
const raw = (sql, ...a) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...a).map((r) => ({ ...r })); } finally { db.close(); } };

function startDaemon(cfgFile) {
  const child = spawn(process.execPath, [BOOTSTRAP, cfgFile], { cwd: root, windowsHide: true, shell: false, stdio: ['pipe', 'pipe', 'pipe'], env: { SystemRoot: SYSTEM_ROOT, TEMP: path.join(run, 'ctmp'), TMP: path.join(run, 'ctmp'), PATH: process.env.PATH } });
  procs.add(child);
  const lines = []; let buf = '';
  child.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i).replace(/\r$/, '')); buf = buf.slice(i + 1); } });
  const waitLine = async (re, ms = 60000) => { const end = Date.now() + ms; while (Date.now() < end) { const l = lines.find((x) => re.test(x)); if (l) return l; await sleep(50); } throw new Error('timeout ' + re + ' ' + lines.join('|')); };
  const send = async (line) => { const n = lines.length; child.stdin.write(line + '\n'); const end = Date.now() + 30000; while (Date.now() < end) { const l = lines.slice(n).find((x) => /^(PAIR|GRANT|ERR|APPROVE)/.test(x)); if (l) return l; await sleep(40); } throw new Error('no answer ' + line.split(' ')[0]); };
  return { child, lines, waitLine, send };
}

const text = (id) => panel.evaluate((x) => document.getElementById(x).textContent, id);
async function waitStatus(re, ms = 90000) {
  const seen = []; const end = Date.now() + ms;
  while (Date.now() < end) { const s = await text('wf-status'); if (seen.at(-1) !== s) seen.push(s); if (re.test(s)) return seen; await sleep(100); }
  throw new Error(`status timeout ${re}; seen: ${seen.join(' > ')}; detail: ${await text('wf-detail')}`);
}
async function openPage(p, kind) {
  const page = await context.newPage();
  await page.goto(`http://127.0.0.1:${pagePort}${p}`, { waitUntil: 'load' });
  if (kind) await page.evaluate((k) => window.kind(k), kind);
  await page.evaluate(() => window.pick('lit'));
  await page.bringToFront();
  return page;
}
const pageQuiet = async (page) => {
  const log = await page.evaluate(() => window.__log);
  assert.equal(log.filter((e) => /^(submit|keydown|keypress|keyup)/.test(e) || e === 'SEND_CLICKED').length, 0, 'no submit, no key, no Send click: ' + log.join(','));
  assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
};

before(async () => {
  assert.equal(process.platform, 'win32');
  fs.mkdirSync(SCRATCH, { recursive: true }); fs.mkdirSync(DATA_PARENT, { recursive: true });
  run = path.join(SCRATCH, 'r-' + rid()); fs.mkdirSync(run);
  const [wt, ctmp, fx, native] = ['wt', 'ctmp', 'fx', 'native'].map((n) => path.join(run, n));
  for (const d of [wt, ctmp, fx, native]) fs.mkdirSync(d);
  const gitExe = execFileSync(path.join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  const g = (...a) => execFileSync(gitExe, a, { cwd: wt, windowsHide: true, stdio: 'ignore' });
  g('init', '-q'); fs.writeFileSync(path.join(wt, 'README.txt'), 'SW-062 disposable project\n'); g('add', 'README.txt'); g('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'f');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)'); ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L'); ic(fx, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  const fixture = path.join(fx, 'b05SecureReturnFixture.mjs'); fs.copyFileSync(FIXTURE_SRC, fixture);
  const { buildSupervisor, verifyBuild } = await import(pathToFileURL(path.join(root, 'apps', 'daemon', 'src', 'runtime', 'windows', 'buildSupervisor.mjs')).href);
  buildSupervisor({ outDir: native }); const built = verifyBuild(native, false);
  const { assertOrInitializePrivateDataRoot } = await import(pathToFileURL(path.join(root, 'apps', 'daemon', 'dist', 'bootstrap', 'privateDataRoot.js')).href);
  dataRoot = path.join(DATA_PARENT, 'probe-' + rid()); assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot }); dbFile = path.join(dataRoot, 'secure-ledger.db');
  port = await freePort();
  const cfg = path.join(run, 'cfg.json');
  fs.writeFileSync(cfg, JSON.stringify({ root, dataRoot, port, pluginId: P, fixture, ctmp, stallTag: 'stallW', gitExe, helperPath: built.helperPath, helperSha256: built.helperSha256, approvedProject: { projectId: PROJECT, root: wt } }));
  daemon = startDaemon(cfg);
  await daemon.waitLine(/^READY port=/);
  ({ server: pageServer, port: pagePort } = await startReturnPageServer());
  const extDir = path.join(run, 'ext');
  execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', `--out-dir=${extDir}`, `--capture-test-origin=http://127.0.0.1:${pagePort}`], { windowsHide: true, stdio: 'ignore' });
  pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
  const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
  assert.ok(fs.existsSync(exe), 'project-local Chromium must be present');
  fs.mkdirSync(path.join(run, 'profile')); fs.mkdirSync(path.join(run, 'cache'));
  context = await pw.chromium.launchPersistentContext(path.join(run, 'profile'), {
    executablePath: exe, headless: false, env: { ...process.env, TEMP: ctmp, TMP: ctmp },
    args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--disk-cache-dir=${path.join(run, 'cache')}`, `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
  });
  const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
  extId = sw.url().split('/')[2];
  panel = await context.newPage();
  await panel.goto(`chrome-extension://${extId}/sidepanel/index.html`, { waitUntil: 'load' });
});

after(async () => {
  try { await context?.close(); } catch { /* closed */ }
  try { pageServer?.close(); pageServer?.closeAllConnections?.(); } catch { /* closed */ }
  for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  await sleep(1000);
  for (const d of [run, dataRoot]) { try { if (d) fs.rmSync(d, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 }); } catch { /* next run */ } }
});

describe('SW-062 one-click panel in real Chromium (manual diagnostic pairing; native host deliberately not registered)', () => {
  it('without the native host the panel shows ONE actionable repair state (NATIVE_HOST_MISSING) and opens the recovery controls', async () => {
    await waitStatus(/^Not connected/);
    const detail = await text('wf-detail');
    // SW-064 environment note: once the user's REAL installation is registered for Google Chrome, this Chromium also finds that host and answers NATIVE_HOST_FORBIDDEN (registered for another extension id)
    // instead of NATIVE_HOST_MISSING. Both are the one actionable 'local connection helper unavailable' repair state.
    assert.match(detail, /^FAILED NATIVE_HOST_(MISSING|FORBIDDEN)/m); if (/NATIVE_HOST_MISSING/.test(detail)) assert.match(detail, /npm run centcom -- install/); assert.match(detail, /Correlation id: corr\./);
    assert.equal(await panel.evaluate(() => document.getElementById('advanced').open), true);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Repair connection');
    const manifest = await panel.evaluate(() => chrome.runtime.getManifest());
    assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    console.log(`BROWSER=Chromium-141 EXTENSION_ID=${extId} NATIVE_SIDE_PANEL_NOT_VERIFIED PHYSICAL_TOOLBAR_GESTURE_NOT_VERIFIED NATIVE_HOST_REGISTRATION_NOT_RUN LIVE_CHATGPT_NOT_RUN`);
  });

  it('after the recovery pairing and a run-click grant, the panel follows the daemon state without any status button', async () => {
    const l = await daemon.send(`pair ${extId}`);
    const m = /^PAIR challenge-id=(\S+) code=(\S+) /.exec(l); assert.ok(m, l);
    await panel.fill('#port', String(port)); await panel.fill('#challenge-id', m[1]); await panel.fill('#pair-code', m[2]);
    await panel.click('#pair-btn');
    await panel.waitForFunction(() => /^PAIRED/.test(document.getElementById('conn-status').textContent));
    const principal = raw('SELECT principal_id p FROM principals WHERE exact_origin=?', `chrome-extension://${extId}`)[0].p;
    assert.match(await daemon.send(`grant-run-click ${principal} ${P} op.stdin`), /^GRANT OK consent=RUN_CLICK/);
    await panel.click('#wf-primary'); // 'Repair connection' -> re-read (the manual session is now present)
    await waitStatus(/^Select an instruction/);
  });

  it('TEXTAREA: Capture -> preview -> Run (one click) -> pushed status -> result preview -> Insert Draft; exact text, unsent, nothing else touched', { timeout: 240000 }, async () => {
    const other = await openPage('/other');
    const page = await openPage('/a');
    await panel.click('#wf-capture');
    await waitStatus(/^Captured/);
    assert.equal(await text('wf-text'), RETURN_PAGE_TEXT, 'the preview is the exact rendered selection');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-text').children.length), 0, 'inert preview: the literal markup created no element');
    assert.equal(await panel.evaluate(() => document.title), 'my-centcom control');
    assert.match(await panel.evaluate(() => document.getElementById('wf-op').selectedOptions[0].textContent), /plugin\.sw062b \/ op\.stdin \(read\) in project\.sw062b/);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Run');
    const launches0 = raw('SELECT COUNT(*) n FROM run_launches')[0].n;
    await panel.click('#wf-primary');
    const seen = await waitStatus(/^Result ready/);
    assert.equal(raw('SELECT COUNT(*) n FROM run_launches')[0].n, launches0 + 1, 'one click, one launch');
    assert.equal(await text('wf-text'), EXPECTED);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Insert Draft');
    await page.bringToFront();
    await panel.click('#wf-primary');
    await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(() => window.composerValue()), EXPECTED, 'exact draft in the ORIGINAL composer');
    assert.equal(await other.evaluate(() => window.composerValue()), '', 'the other tab is untouched');
    await pageQuiet(page);
    assert.deepEqual(raw('SELECT state FROM return_receipts ORDER BY rowid DESC LIMIT 1'), [{ state: 'INSERTED_UNSENT' }]);
    console.log('STATUS_SEQUENCE ' + seen.join(' > '));
    await other.close(); await page.close();
  });

  it('PROSEMIRROR-LIKE composer: the same flow writes the exact text into the editor model', { timeout: 240000 }, async () => {
    const page = await openPage('/pm', 'pm');
    await panel.click('#wf-capture');
    await waitStatus(/^Captured/);
    await panel.click('#wf-primary');
    await waitStatus(/^Result ready/);
    await page.bringToFront();
    await panel.click('#wf-primary');
    await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(() => window.__pmState()), EXPECTED);
    await pageQuiet(page);
    await page.close();
  });

  it('REAL ProseMirror (EditorState) composer through the real extension: Insert Draft is accepted by the editor, persists, and nothing is submitted', { timeout: 240000 }, async () => {
    const page = await openPage('/realpm', 'realpm');
    await panel.click('#wf-capture');
    await waitStatus(/^Captured/);
    await panel.click('#wf-primary');
    await waitStatus(/^Result ready/);
    await page.bringToFront();
    await panel.click('#wf-primary');
    await waitStatus(/^Inserted as an UNSENT draft/);
    for (const w of [0, 400, 1200]) {
      await sleep(w);
      assert.equal(await page.evaluate(() => window.editorText()), EXPECTED, 'the EditorState (not only the DOM) holds the exact text');
      assert.equal(await page.evaluate(() => window.editorEmpty()), false);
    }
    assert.equal(await page.evaluate(() => document.querySelectorAll('[data-empty-paragraph="true"]').length), 0, 'the editor left its empty state');
    await pageQuiet(page);
    assert.deepEqual(raw('SELECT state FROM return_receipts ORDER BY rowid DESC LIMIT 1'), [{ state: 'INSERTED_UNSENT' }]);
    await page.close();
  });

  it('STALE TARGET: a navigated source tab refuses insertion (RETURN_STALE); "Use this tab" rebinds the SAME result to another conversation without re-running', { timeout: 240000 }, async () => {
    const page = await openPage('/src');
    await panel.click('#wf-capture');
    await waitStatus(/^Captured/);
    await panel.click('#wf-primary');
    await waitStatus(/^Result ready/);
    const launches = raw('SELECT COUNT(*) n FROM run_launches')[0].n;
    await page.goto(`http://127.0.0.1:${pagePort}/navigated`, { waitUntil: 'load' });
    await page.bringToFront();
    await panel.click('#wf-primary');
    await waitStatus(/^The original conversation tab changed/);
    assert.equal(await page.evaluate(() => window.composerValue()), '', 'nothing was written into the navigated page');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-rebind').hidden), false);
    const target = await openPage('/target');
    await target.evaluate(() => window.clearPick());
    await panel.click('#wf-rebind');
    await waitStatus(/^Result ready/);
    await panel.click('#wf-primary');
    await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await target.evaluate(() => window.composerValue()), EXPECTED);
    assert.equal(raw('SELECT COUNT(*) n FROM run_launches')[0].n, launches, 'the operation was not run again');
    await pageQuiet(target);
    await page.close(); await target.close();
  });

  it('WORKER STOPPED: the durable state survives in the daemon; with only the diagnostic pairing the panel truthfully asks for repair (the native host re-connects silently: see b08-integrated-automation)', { timeout: 120000 }, async () => {
    const cdp = await context.newCDPSession(panel);
    await cdp.send('ServiceWorker.enable');
    await cdp.send('ServiceWorker.stopAllWorkers');
    await waitStatus(/^Not connected|^Inserted as an UNSENT draft/, 60000);
    const deadline = Date.now() + 60000;
    let s = await text('wf-status');
    while (!/^Not connected/.test(s) && Date.now() < deadline) { await sleep(500); s = await text('wf-status'); }
    assert.match(s, /^Not connected/);
    assert.match(await text('wf-detail'), /NATIVE_HOST_(MISSING|FORBIDDEN)/);
    assert.ok(raw("SELECT COUNT(*) n FROM return_receipts WHERE state='INSERTED_UNSENT'")[0].n >= 3, 'every receipt is durable in the daemon');
  });
});
