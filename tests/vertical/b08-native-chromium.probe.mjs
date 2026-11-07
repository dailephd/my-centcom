import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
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

let dataRoot, run, context, panel, pageServer, pagePort, extId, registered = false, paths;

const text = (x) => panel.evaluate((i) => document.getElementById(i).textContent, x);
async function waitStatus(re, ms = 90000) {
  const seen = []; const end = Date.now() + ms;
  while (Date.now() < end) { let s = ''; try { s = await text('wf-status'); } catch { /* panel reloading */ } if (seen.at(-1) !== s) seen.push(s); if (re.test(s)) return seen; await sleep(150); }
  throw new Error(`timeout ${re}; seen ${seen.join(' > ')}; detail ${await text('wf-detail').catch(() => '')}`);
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
    context = await pw.chromium.launchPersistentContext(path.join(run, 'profile'), {
      executablePath: exe, headless: false, env: { ...process.env, TEMP: ctmp, TMP: ctmp },
      args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
    });
    const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
    assert.equal(sw.url().split('/')[2], extId, 'the pinned key gives the pinned extension id');
    panel = await context.newPage();
    await panel.goto(`chrome-extension://${extId}/sidepanel/index.html`, { waitUntil: 'load' });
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
    assert.equal(await text('wf-text'), EXPECTED);
    await page.bringToFront(); await panel.click('#wf-primary'); await waitStatus(/^Inserted as an UNSENT draft/);
    assert.equal(await page.evaluate(() => window.composerValue()), EXPECTED);
    const cdp = await context.newCDPSession(panel);
    await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers');
    await sleep(25000); // the next long-poll wakes a NEW worker
    assert.match(await text('wf-status'), /^Inserted as an UNSENT draft/, 'worker restart: 0 re-pairings');
    const pid0 = runtimeRec().pid; process.kill(pid0); await sleep(2000);
    await panel.click('#wf-repair');
    await waitStatus(/^Inserted as an UNSENT draft/);
    assert.notEqual(runtimeRec().pid, pid0, 'daemon restarted through the host');
    await panel.evaluate(() => chrome.runtime.reload()).catch(() => undefined);
    await sleep(3000);
    panel = await context.newPage();
    await panel.goto(`chrome-extension://${extId}/sidepanel/index.html`, { waitUntil: 'load' });
    await waitStatus(/^Inserted as an UNSENT draft/);
    const db = new DatabaseSync(path.join(dataRoot, 'secure-ledger.db'), { readOnly: true });
    try { assert.equal(db.prepare('SELECT COUNT(*) n FROM run_launches').get().n, 1, 'never re-run'); } finally { db.close(); }
  });
});
