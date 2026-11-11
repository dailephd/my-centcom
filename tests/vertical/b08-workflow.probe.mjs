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
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw097', 'workflow');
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
const requestMetrics=[];const requestRecords=new WeakMap();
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
  context.on('request',request=>{
    const u=new URL(request.url());if(u.hostname!=='127.0.0.1'||u.port!==String(port)||request.method()!=='POST')return;
    let body={};try{body=JSON.parse(request.postData()??'{}');}catch{}
    const row={path:u.pathname,watch:body.watchOnly===true,started:Date.now(),requestBytes:Buffer.byteLength(request.postData()??'')};requestMetrics.push(row);requestRecords.set(request,row);
  });
  context.on('response',async response=>{const row=requestRecords.get(response.request());if(!row)return;row.elapsedMs=Date.now()-row.started;try{row.responseBytes=(await response.body()).length;}catch{row.unavailable=true;}});
  const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
  extId = sw.url().split('/')[2];
  panel = await context.newPage();
  await panel.goto(`chrome-extension://${extId}/sidepanel/index.html`, { waitUntil: 'load' });
});

after(async () => {
  if(run)fs.writeFileSync(path.join(run,'sw097-r1-all-requests.json'),JSON.stringify(requestMetrics,null,2));
  try { await context?.close(); } catch { /* closed */ }
  try { pageServer?.close(); pageServer?.closeAllConnections?.(); } catch { /* closed */ }
  for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  await sleep(1000);
  // Preserve successful and failed workflow evidence; never remove the fixture ledger automatically.
  console.log('RETAINED_WORKFLOW_EVIDENCE=' + run + ' PRIVATE_LEDGER=' + dataRoot);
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
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Run task');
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

  it('SW096 real extension keeps an exact draft with legitimate blank-paragraph decorations', {timeout:120000}, async()=>{
    const page=await openPage('/realpm','realpm');
    await page.evaluate(()=>{window.__view.destroy();const h=document.createElement('div');document.getElementById('slot').replaceChildren(h);window.mountEditor(h,{mode:'normal',paragraphPlaceholders:true});});
    await panel.click('#wf-capture');await waitStatus(/^Captured/);await panel.click('#wf-primary');await waitStatus(/^Result ready/);
    await page.bringToFront();await panel.click('#wf-primary');await waitStatus(/^Inserted as an UNSENT draft/);
    await sleep(1000);assert.equal(await page.evaluate(()=>window.editorText()),EXPECTED);
    assert.ok(await page.evaluate(()=>document.querySelectorAll('[data-empty-paragraph="true"]').length)>0);
    await pageQuiet(page);assert.deepEqual(raw('SELECT state FROM return_receipts ORDER BY rowid DESC LIMIT 1'),[{state:'INSERTED_UNSENT'}]);await page.close();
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

  // -------------------------------------------------------------------------------------------------------------------------------------------
  // SW-065 reliable input and return. REAL here: Chromium's async clipboard and paste event path, the real panel buttons and paste box, the real worker
  // and daemon. NOT REAL: the Windows OS clipboard (headless Chromium keeps its own clipboard; measured in SW-065, see the report) and chatgpt.com.
  // -------------------------------------------------------------------------------------------------------------------------------------------
  // SW-066: the fixture is the content-fidelity source: literal fences (``` and ~~~), a language id, a tab, 4-space and 2-space indentation, runs of blank lines,
  // Unicode, trailing spaces and TWO trailing line breaks. Its byte count and SHA-256 are pinned constants computed outside the product, so the clipboard hop is
  // compared with an independent value, not with something derived from what the panel produced.
  const MD = '# Release notes\n\n\n```ts\nfunction f() {\n\treturn "é 世界 🚀";\n}\n```\n\n    four-space indented block\n\n~~~python\n  print("x")\n~~~\n\n\n\nTrailing spaces here  \n\n';
  const MD_SHA = '4472834bf42c0f142ad8c2c2399298aca7b761394ff88ff75cda868e117c02e5'; const MD_RESULT_SHA = '5f135141be5b4f926e7e1467987870407d6ebcd46a55a37f075d39d95a609a7e';
  const sha256 = (t) => crypto.createHash('sha256').update(t, 'utf8').digest('hex');
  assert.equal(Buffer.byteLength(MD), 157); assert.equal(sha256(MD), MD_SHA);
  const MD_RESULT = MD + '\n';
  const readClipboard = async (page) => { await page.bringToFront(); return page.evaluate(() => navigator.clipboard.readText()); };
  const copyStatus = () => text('wf-copy-status');
  async function waitCopy(re, ms = 20000) { const end = Date.now() + ms; let s = ''; while (Date.now() < end) { s = await copyStatus(); if (re.test(s)) return s; await sleep(100); } throw new Error(`copy status timeout ${re}: ${s}`); }
  async function pasteIntoPanel() { await panel.click('#wf-paste'); await panel.focus('#wf-paste-box'); await panel.keyboard.press('Control+V'); }
  const noSubmit = async (page) => {
    const log = await page.evaluate(() => window.__log);
    assert.equal(log.filter((e) => /^submit/.test(e) || e === 'SEND_CLICKED' || /^keydown:Enter/.test(e)).length, 0, 'nothing submitted, no Enter, no Send click: ' + log.join(','));
    assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
  };

  it('SW-065 PASTE INPUT: a ChatGPT-like Copy button -> "Paste copied text" (Ctrl+V) -> exact Markdown preview with accurate provenance -> Run; the status line names the reply (no UNEXPECTED_REPLY)', { timeout: 240000 }, async () => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: `http://127.0.0.1:${pagePort}` });
    const page = await openPage('/realpm', 'realpm');
    await page.evaluate(() => window.clearPick());
    await page.evaluate((m) => { window.__copyMarkdown = m; }, MD);
    await page.click('#copybtn');
    assert.equal(await page.evaluate(() => window.__copied), 'OK');
    const clip0 = await readClipboard(page);
    console.log(`SW065_CLIPBOARD_AFTER_PAGE_COPY crlf=${(clip0.match(/\r\n/g) ?? []).length} lf=${(MD.match(/\n/g) ?? []).length} exactLf=${clip0 === MD}`);
    // starts from the previous case's finished task (INSERTED_UNSENT): a new paste may start a new task there
    assert.equal(await panel.evaluate(() => document.getElementById('wf-paste').hidden), false);
    await pasteIntoPanel();
    await waitStatus(/^Captured from your paste/);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-copy').hidden), true, 'no Copy Result without a result');
    assert.equal(await text('wf-text'), MD, 'the preview is the exact Markdown source (CRLF from the clipboard normalized to LF, nothing else)');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-text').children.length), 0, 'inert preview');
    const detail = await text('wf-detail');
    assert.match(detail, /bytes you pasted \(the plain-text clipboard content\)/); assert.match(detail, /Markdown syntax detected/);
    if (clip0 !== MD) assert.match(detail, /Line breaks normalized: \d+ Windows CRLF\/CR line break\(s\) became LF/);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-paste-area').hidden), true, 'the paste box closes after use');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-paste-box').value), '', 'nothing was left in the paste box');
    assert.match(await text('result'), /^CAPTURED \d+ bytes/);
    assert.match(await text('wf-build'), /^Extension 0\.3\.0 build [a-f0-9]{12}$/);
    await panel.click('#wf-primary');
    await waitStatus(/^Result ready/);
    assert.match(await text('result'), /^RUN_STARTED run\.[a-f0-9]{32} /, 'the Run reply is named (it printed UNEXPECTED_REPLY before SW-065)');
    assert.equal(await text('wf-text'), MD_RESULT);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-copy').hidden), false);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Insert Draft', 'the existing automatic insertion stays the primary action');
    await noSubmit(page);
    await page.close();
  });

  it('SW-065 COPY RESULT: one click writes the exact immutable result to the clipboard (COPIED_TO_CLIPBOARD, never "inserted"); a normal Ctrl+V puts it into a composer; duplicates are harmless', { timeout: 240000 }, async () => {
    const launches0 = raw('SELECT COUNT(*) n FROM run_launches')[0].n;
    const receipts0 = raw('SELECT COUNT(*) n FROM return_receipts')[0].n;
    await panel.bringToFront(); // the user clicks in the side panel, which gives it focus
    await panel.click('#wf-copy');
    const receipt = await waitCopy(/^COPIED_TO_CLIPBOARD|^FAILED/);
    assert.match(receipt, new RegExp(`^COPIED_TO_CLIPBOARD ${Buffer.byteLength(MD_RESULT)} bytes sha256 [a-f0-9]{12}\\.\\.\\. at .*Nothing was inserted or sent`));
    assert.equal(/inserted as|INSERTED_UNSENT|submitted/i.test(receipt.replace('Nothing was inserted or sent', '')), false, 'the receipt never claims insertion or submission');
    const page = await openPage('/a');
    await page.evaluate(() => window.clearPick());
    const clip = await readClipboard(page);
    assert.equal(clip.replace(/\r\n/g, '\n'), MD_RESULT, 'the clipboard holds exactly the result (line breaks as the platform stores them)');
    assert.equal(sha256(clip.replace(/\r\n/g, '\n')), MD_RESULT_SHA, 'SW-066: the clipboard bytes (LF form) equal the PINNED digest of the source plus the one LF the operation appends');
    assert.equal((clip.match(/\r\n/g) ?? []).length, 20, 'SW-066: the only platform change is LF -> CRLF, 20 breaks (19 in the source + the appended one)');
    assert.equal(clip.replace(/\r\n/g, '').includes('\r'), false, 'no stray CR');
    console.log(`SW065_CLIPBOARD_AFTER_COPY_RESULT crlf=${(clip.match(/\r\n/g) ?? []).length} exactBytes=${clip === MD_RESULT}`);
    // the user's normal paste into the composer (a textarea normalizes CRLF to LF, as every browser does)
    await page.click('#prompt-textarea');
    await page.keyboard.press('Control+V');
    assert.equal(await page.evaluate(() => window.composerValue()), MD_RESULT, 'pasted byte-for-byte into the message box by the USER');
    await noSubmit(page);
    // a REAL ProseMirror composer: what a stock editor makes of a plain-text paste (recorded; chatgpt.com uses its own paste handling: NOT_VERIFIED)
    const pm = await openPage('/realpm', 'realpm');
    await pm.evaluate(() => window.clearPick());
    await pm.click('.ProseMirror');
    await pm.keyboard.press('Control+V');
    await sleep(300);
    const pmText = await pm.evaluate(() => window.editorText());
    const nonEmpty = (s) => s.split('\n').filter((l) => l !== '');
    assert.deepEqual(nonEmpty(pmText), nonEmpty(MD_RESULT), 'every non-empty line, with its spaces, tab and Unicode, reaches the editor state in order');
    console.log(`SW065_STOCK_PROSEMIRROR_PASTE exact=${pmText === MD_RESULT} blankLinesKept=${pmText.split('\n').length === MD_RESULT.split('\n').length}`);
    await noSubmit(pm);
    // duplicate actions: a second copy writes the same bytes; nothing was inserted, re-run or recorded by copying
    await panel.bringToFront();
    await panel.click('#wf-copy');
    assert.match(await waitCopy(/\(copied 2 times; same bytes each time\)/), /^COPIED_TO_CLIPBOARD/);
    assert.equal((await readClipboard(page)).replace(/\r\n/g, '\n'), MD_RESULT);
    assert.match(await text('wf-status'), /^Result ready/, 'copying never changes the workflow phase');
    assert.equal(raw('SELECT COUNT(*) n FROM run_launches')[0].n, launches0, 'never re-run');
    assert.equal(raw('SELECT COUNT(*) n FROM return_receipts')[0].n, receipts0, 'copying records no insertion');
    await page.close(); await pm.close();
  });

  // ENVIRONMENT LIMIT (measured in SW-065, recorded in the report): headless Chromium lets an extension page write the clipboard on a click even when it is
  // not the focused document, and a CDP 'clipboard-write' denial does not apply to an extension origin. A genuine browser refusal therefore cannot be
  // produced here; the refusal is SIMULATED by making the panel's clipboard write reject exactly as Chrome rejects it (DOMException NotAllowedError).
  it('SW-065 REFUSALS (SIMULATED browser refusal): a rejected clipboard write and a missing clipboard API copy NOTHING, say so, and keep the result and both actions', { timeout: 120000 }, async () => {
    const page = await openPage('/a');
    await page.evaluate(() => window.clearPick());
    await page.bringToFront();
    await page.evaluate(() => navigator.clipboard.writeText('SW065-UNCHANGED-MARKER'));
    // (1) the browser refuses the write (permission denied / document not focused => NotAllowedError)
    await panel.evaluate(() => { navigator.clipboard.write = () => Promise.reject(new DOMException('Write permission denied.', 'NotAllowedError')); });
    await panel.bringToFront();
    await panel.click('#wf-copy');
    const denied = await waitCopy(/^FAILED|^COPIED/);
    assert.match(denied, /^FAILED CLIPBOARD_WRITE_DENIED/); assert.match(denied, /Detail: BROWSER_ERROR=NOTALLOWEDERROR/); assert.match(denied, /nothing was sent/);
    assert.equal(await readClipboard(page), 'SW065-UNCHANGED-MARKER', 'nothing was copied');
    await sleep(1500);
    assert.match(await copyStatus(), /^FAILED CLIPBOARD_WRITE_DENIED/, 'the failure stays on screen across refreshes');
    await panel.evaluate(() => { delete navigator.clipboard.write; });
    // (2) no clipboard API at all in the panel (simulated by removing it): nothing copied, the manual selection fallback works
    await panel.evaluate(() => { window.__savedCI = window.ClipboardItem; window.ClipboardItem = undefined; });
    await panel.click('#wf-copy');
    assert.match(await waitCopy(/^FAILED/), /^FAILED CLIPBOARD_UNAVAILABLE/);
    await panel.evaluate(() => { window.ClipboardItem = window.__savedCI; });
    await panel.click('#wf-select');
    // measured: Chromium's selection text of the <pre> omits the FINAL line break (everything else is exact), and the panel says so
    assert.equal(await panel.evaluate(() => getSelection().toString()), MD_RESULT.replace(/\n$/, ''), '"Select result text" selects the result for a manual Ctrl+C');
    assert.match(await copyStatus(), /A selection leaves out the final line break; Copy Result is byte-exact/);
    // the result and both actions are intact after every refusal
    assert.match(await text('wf-status'), /^Result ready/); assert.equal(await text('wf-text'), MD_RESULT);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-copy').hidden || document.getElementById('wf-copy').disabled), false);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Insert Draft');
    await page.close();
  });

  it('SW-065 INSERT FAILS -> COPY: a refusing editor yields READBACK_MISMATCH with its full Detail KEPT on screen; Copy Result works at once; nothing is re-run or sent', { timeout: 240000 }, async () => {
    const page = await openPage('/pm', 'pmrevert'); // an editor that refuses (re-renders its own empty state), as the live composer did
    await panel.click('#wf-capture');
    await waitStatus(/^Captured/);
    await panel.click('#wf-primary');
    await waitStatus(/^Result ready/);
    const launches0 = raw('SELECT COUNT(*) n FROM run_launches')[0].n;
    await page.bringToFront();
    await panel.click('#wf-primary'); // Insert Draft
    await waitStatus(/^Insert Draft failed; nothing was sent and the result is kept/);
    assert.equal(await page.evaluate(() => window.__pmState()), '', 'the refused draft was rolled back');
    await sleep(2500); // at least one more refresh of the view: the detail must still be there
    const d = await text('wf-detail');
    assert.match(d, /FAILED READBACK_MISMATCH/); assert.match(d, /Detail: DRAFT_RESTORED S=[A-Z]+ E=\d+ O=\d+ F=\d+ X=[A-Z]+ C=[A-Z]+ D=[A-F0-9]{8}\.[A-F0-9]{8} P=\d R=1/); assert.match(d, /Correlation id: corr\./); assert.match(d, /Next: Click Copy Result/);
    assert.equal((d.match(/FAILED READBACK_MISMATCH/g) ?? []).length, 1, 'shown once, not duplicated');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-copy').hidden), false, 'Copy Result is immediately available');
    await panel.bringToFront();
    await panel.click('#wf-copy');
    assert.match(await waitCopy(/^COPIED_TO_CLIPBOARD|^FAILED/), /^COPIED_TO_CLIPBOARD/);
    assert.equal((await readClipboard(page)).replace(/\r\n/g, '\n'), RETURN_PAGE_TEXT + '\n');
    assert.equal(raw('SELECT COUNT(*) n FROM run_launches')[0].n, launches0, 'the coding agent was not run again');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-primary').textContent), 'Insert Draft', 'Insert Draft can still be retried');
    await noSubmit(page);
    await page.close();
  });

  it('SW-065 PASTE REFUSALS: a waiting result cannot be pushed out by a paste; empty, HTML-only and oversized pastes and typed text are never used; nothing is captured', { timeout: 120000 }, async () => {
    assert.match(await text('wf-status'), /^Insert Draft failed/);
    assert.equal(await panel.evaluate(() => document.getElementById('wf-paste').hidden), true, 'no paste while an un-inserted result waits');
    // Start over brings the previous undismissed task back into view (SW-062 behaviour): the copied-but-never-inserted paste task (RETURN_READY, paste
    // still refused there), then the finished STALE TARGET task (INSERTED_UNSENT), where a paste is allowed
    const seenPhases = [];
    for (let i = 0; i < 4 && await panel.evaluate(() => document.getElementById('wf-paste').hidden); i += 1) {
      const before = await text('wf-status');
      await panel.click('#wf-dismiss');
      const end = Date.now() + 20000;
      while ((await text('wf-status')) === before && Date.now() < end) await sleep(100);
      seenPhases.push((await text('wf-status')).split('.')[0]);
    }
    console.log('SW065_START_OVER_SEQUENCE ' + seenPhases.join(' > '));
    assert.equal(await panel.evaluate(() => document.getElementById('wf-paste').hidden), false);
    const status0 = await text('wf-status');
    const page = await openPage('/a');
    await page.evaluate(() => window.clearPick());
    const caps0 = raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n;
    const tryPaste = async (code) => { await pasteIntoPanel(); const end = Date.now() + 10000; let s = ''; while (Date.now() < end) { s = await text('wf-paste-status'); if (s) break; await sleep(100); } assert.match(s, new RegExp(`^FAILED ${code}`)); await panel.click('#wf-paste-cancel'); };
    const pageWrites = async (s) => { await page.bringToFront(); await page.evaluate((x) => navigator.clipboard.writeText(x), s); };
    await pageWrites('   \n\t  ');
    await tryPaste('PASTE_EMPTY');
    await page.bringToFront(); await page.click('#copyhtml'); assert.equal(await page.evaluate(() => window.__copied), 'OK');
    await tryPaste('PASTE_NO_PLAIN_TEXT');
    await pageWrites('x'.repeat(40000));
    await tryPaste('PASTE_TOO_LARGE');
    await panel.click('#wf-paste'); await panel.focus('#wf-paste-box'); await panel.keyboard.type('typed, not pasted');
    assert.equal(await panel.evaluate(() => document.getElementById('wf-paste-box').value), '', 'typing into the paste box is refused');
    await panel.click('#wf-paste-cancel');
    assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, caps0, 'no refused paste created a capture');
    assert.equal(await text('wf-status'), status0, 'the workflow did not move');
    await page.close();
  });

  it('SW096 controlled coding-status reply without a proposal retains the real daemon return and clears stale review controls', { timeout:120000 }, async()=>{
    const page=await openPage('/a');
    await panel.click('#wf-capture');await waitStatus(/^Captured/);
    // This legacy bootstrap has no coding routes. Only the presentation reply
    // is controlled here; Run, immutable return, authorization and insertion stay real.
    await panel.uncheck('#wf-coding-mode');
    await panel.evaluate(()=>{const original=chrome.runtime.sendMessage.bind(chrome.runtime);window.restoreCodingReply=()=>{chrome.runtime.sendMessage=original;};chrome.runtime.sendMessage=(m,...a)=>m.type==='CODING_STATUS'?Promise.resolve({ok:true,type:'CODING',data:{coding:true,lifecycleState:'COMPLETED',proposals:[]}}):original(m,...a);});
    await panel.evaluate(()=>{for(const id of ['reviewed-patch','local-commit','reviewed-confirmation'])document.getElementById(id).hidden=false;});
    await panel.click('#wf-primary');await waitStatus(/^Result ready/);
    await panel.waitForFunction(()=>document.getElementById('coding-status').textContent.includes('No valid proposal'));
    assert.equal(await panel.isVisible('#wf-primary'),true);
    assert.equal(await text('wf-primary'),'Insert Draft');
    for(const id of ['reviewed-patch','local-commit','reviewed-confirmation'])assert.equal(await panel.isVisible('#'+id),false,id);
    await page.bringToFront();await panel.click('#wf-primary');await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(()=>window.composerValue()),EXPECTED);await pageQuiet(page);
    await panel.evaluate(()=>window.restoreCodingReply());await page.close();
  });

  it('SW-097 editable exact task -> one Run -> durable console -> toggle/copy diagnostics -> return', {timeout:240000}, async()=>{
    const page=await openPage('/sw097');
    await panel.click('#wf-capture');await waitStatus(/^Captured/);
    const code='  const p = "C:\\repo\\file";\n\t```js\n  const rocket = "\u{1f680}";\n```\n\n';
    await panel.fill('#task-editor',code);
    assert.equal(await panel.inputValue('#task-editor'),code);
    assert.match(await text('task-fidelity'),/Edited/);
    const launches0=raw('SELECT COUNT(*) n FROM run_launches')[0].n;
    await panel.click('#wf-primary');await waitStatus(/^Result ready/);
    assert.equal(raw('SELECT COUNT(*) n FROM run_launches')[0].n,launches0+1);
    assert.equal(await text('wf-text'),code+'\n');
    await panel.waitForFunction(()=>document.getElementById('activity-console').textContent.includes('C06'));
    assert.match(await text('activity-health'),/authenticated/);
    const runState=await text('wf-text');
    for(let i=0;i<3;i++){
      await panel.click('#diag-btn');assert.equal(await text('diag-btn'),'Hide diagnostics');
      assert.equal(await panel.getAttribute('#diag-btn','aria-expanded'),'true');
      assert.match(await text('activity-console'),/C06.*OBSERVED/);
      await panel.click('#diag-btn');assert.equal(await text('diag-btn'),'Show diagnostics');
      assert.equal(await text('wf-text'),runState);
    }
    await panel.click('#diag-btn');
    await panel.bringToFront();await panel.click('#copy-diagnostics');
    await panel.waitForFunction(()=>/^Copied exact/.test(document.getElementById('diag-copy-status').textContent));
    const report=(await readClipboard(page)).replace(/\r\n/g,'\n');
    assert.equal(report,await text('diag-out'));
    assert.match(report,/C06.*OBSERVED/);assert.match(report,/productionTEST=DISABLED/);
    assert.match(report,/connection=CONNECTED/);assert.match(report,/processStatus=Completed - exit code 0/);assert.match(report,/processEvidence=OBSERVED/);
    assert.equal(report.includes(code),false,'no task text in diagnostics');
    await panel.evaluate(()=>{navigator.clipboard.write=()=>Promise.reject(new DOMException('denied','NotAllowedError'));});
    await panel.click('#copy-diagnostics');
    await panel.waitForFunction(()=>/^Copy diagnostics failed/.test(document.getElementById('diag-copy-status').textContent));
    await panel.evaluate(()=>{delete navigator.clipboard.write;});
    // Oversize diagnostic data is a simulated worker-response fault; no clipboard write is permitted.
    await panel.evaluate(()=>{const send=chrome.runtime.sendMessage;window.__sw097Send=send;chrome.runtime.sendMessage=(m)=>m.type==='GET_DIAGNOSTICS'?Promise.resolve({ok:true,text:'x'.repeat(48001)}):send.call(chrome.runtime,m);});
    await panel.click('#copy-diagnostics');
    await panel.waitForFunction(()=>/size limit/.test(document.getElementById('diag-copy-status').textContent));
    await panel.evaluate(()=>{chrome.runtime.sendMessage=window.__sw097Send;});
    await page.bringToFront();await panel.click('#wf-primary');await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(()=>window.composerValue()),code+'\n');await noSubmit(page);
    await panel.screenshot({path:path.join(run,'sw097-panel.png'),fullPage:true});
    await sleep(500);const idleStart=Date.now(),idleIndex=requestMetrics.length;await sleep(22000);
    const idle=requestMetrics.slice(idleIndex);fs.writeFileSync(path.join(run,'sw097-r1-idle-requests.json'),JSON.stringify({durationMs:Date.now()-idleStart,requests:idle},null,2));
    assert.ok(idle.length>=1 && idle.length<=2,JSON.stringify(idle));assert.ok(idle.every(r=>r.watch),'healthy terminal idle must not re-fetch workflow/activity/coding: '+JSON.stringify(idle));
    await panel.reload();await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await text('diag-btn'),'Show diagnostics');
    assert.equal(await text('wf-text'),code+'\n');
    await sleep(500);const reopenedIndex=requestMetrics.length;await sleep(22000);
    const reopened=requestMetrics.slice(reopenedIndex);assert.ok(reopened.length>=1 && reopened.length<=2,JSON.stringify(reopened));assert.ok(reopened.every(r=>r.watch),'reopening shares one listener');
    assert.ok(requestMetrics.some(r=>r.watch && r.elapsedMs>=18000 && r.responseBytes<400),'observed compact bounded liveness renewal');
    fs.writeFileSync(path.join(run,'sw097-r1-reopened-requests.json'),JSON.stringify({durationMs:22000,requests:reopened},null,2));
    await page.close();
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
    await panel.evaluate(()=>{const send=chrome.runtime.sendMessage;window.__offlineCodingReads=0;chrome.runtime.sendMessage=(m)=>{if(m.type==='CODING_STATUS')window.__offlineCodingReads++;return send.call(chrome.runtime,m);};});
    await sleep(3500);assert.equal(await panel.evaluate(()=>window.__offlineCodingReads),0,'disconnected panel cannot bypass worker recovery backoff with detail reads');
    assert.ok(raw("SELECT COUNT(*) n FROM return_receipts WHERE state='INSERTED_UNSENT'")[0].n >= 3, 'every receipt is durable in the daemon');
  });
});
