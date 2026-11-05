import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import net from 'node:net';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ReturnCargoV1Schema, ShipmentSelectionV1Schema, ArtifactRecordV1Schema } from '@my-centcom/contracts';

import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { FakePluginDriver } from '../../apps/daemon/dist/plugins/drivers/fakePluginDriver.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import {
  createFakeEvidenceSource,
  sha256,
  CONTENT,
  ARTIFACT_ID,
  RUN_ID,
  CONVERSATION_ID,
  EXCLUDED_PATH,
  UNSELECTED_ARTIFACT_ID,
} from '../fixtures/m04FakeEvidenceSource.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..', '..');
const extDistDir = path.resolve(rootDir, 'apps', 'extension', 'dist');

process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(rootDir, '.switchyard-dev', 'tools', 'browsers');

async function resolveChromium() {
  try {
    return (await import('playwright')).chromium;
  } catch {
    const localPwPath = path.join(
      rootDir, '.switchyard-dev', 'tools', 'playwright', 'node_modules', 'playwright', 'index.mjs'
    );
    return (await import(pathToFileURL(localPwPath).href)).chromium;
  }
}

const TOKEN = 'm04-evidence-browser-token';

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const closeServer = (server) =>
  new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
const connectRefused = (port) =>
  new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.once('connect', () => {
      socket.destroy();
      resolve(false);
    });
    socket.once('error', () => resolve(true));
  });
const readBody = (req) =>
  new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });

describe('M04 Read-only Evidence Browser Suite (real Chromium + real service worker)', () => {
  let context;
  let extensionId;
  let tempProfileDir;
  let daemonServer;
  let driver;
  let source;
  let proxyServer;
  let proxyPort;
  let tamperMode = 'none';
  let tornDown = false;

  const observed = [];
  const allowedOrigins = [];

  async function openProbe(params = {}, daemonUrl = daemonServer.url) {
    const query = new URLSearchParams({ daemonUrl, token: TOKEN, ...params });
    const page = await context.newPage();
    await page.goto(`chrome-extension://${extensionId}/probe/index.html?${query.toString()}`, { waitUntil: 'load' });
    return page;
  }
  const textOf = (page, id) => page.evaluate((i) => document.getElementById(i)?.innerText ?? '', id);
  async function waitForStatus(page, prefix, timeout = 10000) {
    await page.waitForFunction(
      (p) => (document.getElementById('status-area')?.innerText ?? '').startsWith(p),
      prefix,
      { timeout }
    );
    return textOf(page, 'status-area');
  }
  const evidenceRequests = () =>
    observed.filter((o) => o.method === 'POST' && o.url === '/v1/dispatch');

  before(async () => {
    assert.ok(fs.existsSync(path.join(extDistDir, 'manifest.json')), 'extension dist missing; run npm run build');
    const chromium = await resolveChromium();
    tempProfileDir = path.join(rootDir, '.switchyard-dev', 'cache', 'tmp', `browser-m04-evidence-${Date.now()}`);
    fs.mkdirSync(tempProfileDir, { recursive: true });
    const chromiumExecutable = path.join(
      rootDir, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe'
    );
    assert.ok(fs.existsSync(chromiumExecutable), 'project-local Chromium must be present (test must not skip)');

    context = await chromium.launchPersistentContext(tempProfileDir, {
      executablePath: chromiumExecutable,
      headless: false,
      args: [
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        '--no-default-browser-check',
        `--disable-extensions-except=${extDistDir}`,
        `--load-extension=${extDistDir}`,
      ],
    });
    let sw = context.serviceWorkers()[0];
    if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    extensionId = sw.url().split('/')[2];
    assert.ok(extensionId, 'extension origin discovered from Chromium');
    // The trusted origin comes from the browser, never from a request body.
    allowedOrigins.push(`chrome-extension://${extensionId}`);

    driver = new FakePluginDriver();
    source = createFakeEvidenceSource();
    daemonServer = await startM03Daemon(
      {
        driver,
        authorize: authorizeM03Fixture,
        coordinator: createInMemoryCoordinator(driver),
        expectedToken: TOKEN,
        allowedOrigins,
        evidenceSource: source,
        requestObserver: (o) => observed.push(o),
      },
      0
    );

    // Tamper proxy: forwards to the real daemon and mutates the successful body per mode.
    proxyServer = http.createServer(async (req, res) => {
      const body = await readBody(req);
      const upstream = http.request(
        { host: '127.0.0.1', port: daemonServer.port, path: req.url, method: req.method, headers: { 'content-type': 'application/json' } },
        async (up) => {
          const text = await readBody(up);
          let json = JSON.parse(text);
          const d = json.data;
          if (d) {
            switch (tamperMode) {
              case 'file-sha':
                d.file.sha256 = 'f'.repeat(64);
                break;
              case 'file-content':
                d.file.content = 'M04_EVIDENCE_TAMPERED\n';
                break;
              case 'artifact-digest':
                d.artifacts[0].immutableSnapshotSha256 = 'e'.repeat(64);
                d.selection.selectedItems[0].sha256 = 'e'.repeat(64);
                break;
              case 'selection-digest':
                d.selection.selectedItems[0].sha256 = 'd'.repeat(64);
                break;
              case 'forged-selection-id':
                // Unknown artifact id carrying a valid-looking (real) digest.
                d.selection.selectedItems[0].artifactId = 'artifact.m04-forged-unknown';
                break;
              case 'excluded-selection-id':
                // Selection names the excluded artifact, which was never delivered in artifacts[].
                d.selection.selectedItems[0].artifactId = UNSELECTED_ARTIFACT_ID;
                break;
              case 'wrong-request-id':
                json.requestId = 'req.someone-else';
                break;
              case 'false-provenance':
                d.provenance.realProjectFile = true;
                break;
              default:
                break;
            }
          }
          res.writeHead(up.statusCode, { 'content-type': 'application/json' });
          res.end(JSON.stringify(json));
        }
      );
      upstream.end(body);
    });
    proxyPort = await listen(proxyServer);
  });

  after(async () => {
    if (tornDown) return;
    await context?.close().catch(() => {});
    await daemonServer?.close().catch(() => {});
    if (proxyServer) await closeServer(proxyServer);
    if (tempProfileDir && fs.existsSync(tempProfileDir)) {
      try { fs.rmSync(tempProfileDir, { recursive: true, force: true }); } catch { /* locked by OS */ }
    }
  });

  it('X1: Prepare Return is unavailable until evidence has been fetched; nothing happens on page load', async () => {
    const before = evidenceRequests().length;
    const page = await openProbe({ evidenceRequestId: 'req.x1' });
    assert.equal(await page.evaluate(() => document.getElementById('prepare-return-button').disabled), true);
    assert.equal(await textOf(page, 'evidence-area'), '');
    assert.equal(evidenceRequests().length, before, 'no request on load');
    await page.close();
  });

  it('X2 (E01/E02/E11/E06): the real service worker fetches exact content with a verified digest and preserved correlation', async () => {
    const page = await openProbe({ evidenceRequestId: 'req.x2-evidence' });
    const beforeCount = evidenceRequests().length;
    await page.click('#evidence-button');
    assert.equal(await waitForStatus(page, 'EVIDENCE_OK'), 'EVIDENCE_OK');

    const shown = await page.evaluate(() => document.getElementById('evidence-area').textContent);
    assert.equal(shown, CONTENT);
    assert.equal(await page.evaluate(() => document.getElementById('evidence-area').getAttribute('data-sha256')), sha256(CONTENT));
    assert.equal(await page.evaluate(() => document.getElementById('evidence-area').getAttribute('data-request-id')), 'req.x2-evidence');

    const sent = evidenceRequests();
    assert.equal(sent.length, beforeCount + 1);
    const last = sent[sent.length - 1];
    assert.equal(last.origin, `chrome-extension://${extensionId}`, 'request carried the real extension origin');
    assert.equal(source.calls.readFile.at(-1).relativePath, 'reports/m04-evidence.txt');
    assert.equal(driver.invocationCount, 0, 'read-only fetch never invoked the fake CLI driver');
    await page.close();
  });

  it('X3 (E07/E08/E10/E12): Prepare Return presents only the selected cargo and performs no ChatGPT submission', async () => {
    const pagesBefore = context.pages().length;
    const page = await openProbe({ evidenceRequestId: 'req.x3-evidence' });
    await page.click('#evidence-button');
    await waitForStatus(page, 'EVIDENCE_OK');
    assert.equal(await page.evaluate(() => document.getElementById('prepare-return-button').disabled), false);
    assert.equal(await textOf(page, 'cargo-area'), '', 'no cargo before the explicit click');

    await page.click('#prepare-return-button');
    assert.equal(await waitForStatus(page, 'RETURN_PREPARED'), 'RETURN_PREPARED: PREPARED_NOT_DELIVERED');

    const prepared = JSON.parse(await page.evaluate(() => document.getElementById('cargo-area').getAttribute('data-cargo')));
    const cargo = ReturnCargoV1Schema.parse(prepared.cargo);
    const selection = ShipmentSelectionV1Schema.parse(prepared.selection);
    const artifacts = prepared.artifacts.map((a) => ArtifactRecordV1Schema.parse(a));

    assert.equal(cargo.runId, RUN_ID);
    assert.equal(cargo.conversationId, CONVERSATION_ID);
    assert.deepEqual(cargo.selectedArtifactIds, [ARTIFACT_ID]);
    assert.equal(cargo.userApproved, true);
    assert.ok(cargo.markdownSnippet.includes(CONTENT), 'exact selected content');
    assert.equal(selection.selectionApprovedByUser, true);
    assert.equal(selection.selectedItems[0].sha256, sha256(CONTENT), 'snapshot digest preserved');
    assert.equal(artifacts.length, 1);
    assert.equal(artifacts[0].artifactId, ARTIFACT_ID);

    // The excluded artifact is nowhere in the document, the cargo or the selection.
    const html = await page.content();
    for (const needle of [UNSELECTED_ARTIFACT_ID, 'M04_EXCLUDED_BETA', EXCLUDED_PATH]) {
      assert.ok(!html.includes(needle), `${needle} must not appear in the page`);
      assert.ok(!JSON.stringify(prepared).includes(needle), `${needle} must not appear in prepared cargo`);
    }

    // Prepared is not delivered: nothing was inserted, attached or submitted, and no ChatGPT page exists.
    assert.equal(prepared.deliveryStatus, 'PREPARED_NOT_DELIVERED');
    assert.equal(prepared.composerInsertion, 'NOT_PERFORMED');
    assert.equal(prepared.submitted, false);
    assert.equal(context.pages().length, pagesBefore + 1, 'only the probe page was opened');
    assert.ok(context.pages().every((p) => !/chatgpt\.com/.test(p.url())));
    assert.equal(driver.invocationCount, 0);
    await page.close();
  });

  it('X4 (E03/E04): daemon denials surface as visible rejections without effects', async () => {
    const denied = await openProbe({ evidenceRequestId: 'req.x4-path', evidencePath: EXCLUDED_PATH });
    await denied.click('#evidence-button');
    assert.equal(await waitForStatus(denied, 'EVIDENCE_ERROR'), 'EVIDENCE_ERROR: DAEMON_REJECTED CONTENT_BOUNDS_OR_PATH_DENIAL (HTTP 403)');
    assert.equal(await denied.evaluate(() => document.getElementById('prepare-return-button').disabled), true);
    await denied.close();

    const badToken = await openProbe({ evidenceRequestId: 'req.x4-token', token: 'wrong-token' });
    await badToken.click('#evidence-button');
    assert.equal(await waitForStatus(badToken, 'EVIDENCE_ERROR'), 'EVIDENCE_ERROR: DAEMON_REJECTED MISSING_OR_INVALID_AUTHORIZATION (HTTP 401)');
    await badToken.close();
    assert.equal(driver.invocationCount, 0);
  });

  it('X5 (E09/E11): tampered digests, tampered content, false provenance and wrong correlation are rejected by the worker', async () => {
    const cases = [
      ['file-sha', 'FILE_DIGEST_MISMATCH'],
      ['file-content', 'FILE_DIGEST_MISMATCH'],
      ['artifact-digest', 'ARTIFACT_DIGEST_MISMATCH'],
      ['selection-digest', 'SELECTION_PROVENANCE_INVALID'],
      ['false-provenance', 'PROVENANCE_INVALID'],
      ['forged-selection-id', 'SELECTION_PROVENANCE_INVALID'],
      ['excluded-selection-id', 'SELECTION_PROVENANCE_INVALID'],
      ['wrong-request-id', 'CORRELATION_MISMATCH'],
    ];
    const proxyUrl = `http://127.0.0.1:${proxyPort}`;
    for (const [mode, reason] of cases) {
      tamperMode = mode;
      const page = await openProbe({}, proxyUrl);
      const response = await page.evaluate(
        (args) => chrome.runtime.sendMessage(args),
        { action: 'FETCH_FIXTURE_EVIDENCE', daemonUrl: proxyUrl, token: TOKEN, requestId: `req.x5-${mode}` }
      );
      assert.equal(response.success, false, `${mode} must not succeed`);
      assert.equal(response.errorType, 'MALFORMED_RESPONSE');
      assert.ok(response.error.includes(reason), `${mode}: expected ${reason}, got ${response.error}`);

      // A rejected response must not enable or support Prepare Return.
      const prepare = await page.evaluate(
        (id) => chrome.runtime.sendMessage({ action: 'PREPARE_FIXTURE_RETURN', requestId: id }),
        `req.x5-${mode}`
      );
      assert.equal(prepare.success, false);
      assert.equal(prepare.errorType, 'EVIDENCE_REQUIRED');
      assert.equal(prepare.cargo, undefined, `${mode}: no cargo is prepared`);
      assert.notEqual(prepare.submitted, true, `${mode}: nothing is submitted`);
      assert.notEqual(prepare.composerInsertion, 'PERFORMED');
      await page.close();
    }
    tamperMode = 'none';

    // Control: the same proxy path with no tampering succeeds.
    const page = await openProbe({}, proxyUrl);
    const ok = await page.evaluate(
      (args) => chrome.runtime.sendMessage(args),
      { action: 'FETCH_FIXTURE_EVIDENCE', daemonUrl: proxyUrl, token: TOKEN, requestId: 'req.x5-control' }
    );
    assert.equal(ok.success, true);
    assert.equal(ok.file.content, CONTENT);
    await page.close();
    assert.equal(driver.invocationCount, 0);
  });

  it('X6 (Origin): the daemon rejects the same request when this extension origin is not configured', async () => {
    // A second daemon with no allowed origins (default) must refuse the genuine extension origin.
    const strictDriver = new FakePluginDriver();
    const strictObserved = [];
    const strict = await startM03Daemon(
      {
        driver: strictDriver,
        authorize: authorizeM03Fixture,
        coordinator: createInMemoryCoordinator(strictDriver),
        expectedToken: TOKEN,
        evidenceSource: createFakeEvidenceSource(),
        requestObserver: (o) => strictObserved.push(o),
      },
      0
    );
    try {
      const page = await openProbe({ evidenceRequestId: 'req.x6' }, strict.url);
      await page.click('#evidence-button');
      // The Origin gate runs before body parsing, so its 403 carries the placeholder correlation id; the
      // worker therefore (correctly) refuses it as uncorrelatable. Either way the request fails closed.
      assert.equal(await waitForStatus(page, 'EVIDENCE_ERROR'), 'EVIDENCE_ERROR: MALFORMED_RESPONSE (HTTP 403)');
      assert.equal(strictObserved.length, 1);
      assert.equal(strictObserved[0].origin, `chrome-extension://${extensionId}`, 'daemon saw the genuine extension origin');
      assert.equal(strictDriver.invocationCount, 0);
      await page.close();
    } finally {
      await strict.close();
    }
  });

  it('X7: all browser, server and proxy processes terminate cleanly', async () => {
    const ports = [daemonServer.port, proxyPort];
    const profileDir = tempProfileDir;
    tornDown = true;
    await context.close();
    await daemonServer.close();
    await closeServer(proxyServer);
    for (const port of ports) {
      assert.equal(await connectRefused(port), true, `port ${port} must no longer accept connections`);
    }
    await new Promise((r) => setTimeout(r, 1500));
    const listing = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | ForEach-Object { $_.CommandLine }"],
      { encoding: 'utf8', windowsHide: true }
    );
    assert.ok(!listing.includes(path.basename(profileDir)), 'no chrome.exe may still reference the isolated profile');
    fs.rmSync(profileDir, { recursive: true, force: true });
    assert.equal(fs.existsSync(profileDir), false);
  });
});
