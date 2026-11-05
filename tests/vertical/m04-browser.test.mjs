import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { FakePluginDriver } from '../../apps/daemon/dist/plugins/drivers/fakePluginDriver.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import { startFixtureServer } from '../fixtures/staticServer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..', '..');
const extDistDir = path.resolve(rootDir, 'apps', 'extension', 'dist');
const reportsDir = path.join(rootDir, '.switchyard-dev', 'reports');

process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(rootDir, '.switchyard-dev', 'tools', 'browsers');

async function resolveChromium() {
  try {
    const pw = await import('playwright');
    return pw.chromium;
  } catch {
    const localPwPath = path.join(
      rootDir, '.switchyard-dev', 'tools', 'playwright', 'node_modules', 'playwright', 'index.mjs'
    );
    const pw = await import(pathToFileURL(localPwPath).href);
    return pw.chromium;
  }
}

const VALID_TOKEN = 'm04-browser-token-valid';
const SENTINEL = 'M03_SENTINEL_ALPHA';

function sha256Fingerprint(tabId, sourceUrl, conversationId, text) {
  return crypto
    .createHash('sha256')
    .update(Buffer.from(JSON.stringify([tabId, sourceUrl, conversationId, text]), 'utf8'))
    .digest('hex');
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

function connectRefused(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.once('connect', () => {
      socket.destroy();
      resolve(false);
    });
    socket.once('error', () => resolve(true));
  });
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

describe('M04 Headless Chromium Vertical Connection Suite', () => {
  let context;
  let sw;
  let extensionId;
  let tempProfileDir;
  let fixtureServer;
  let daemonServer;
  let driver;
  let conversationPage;
  let decoyServer;
  let decoyPort;
  let spoofServer;
  let spoofPort;
  let tornDown = false;

  const decoyHits = [];
  const observed = [];
  const allowedOrigins = [];
  let spoofMode = 'good';

  const dispatchRequests = () => observed.filter((o) => o.method === 'POST' && o.url === '/v1/dispatch');

  async function openProbe(params = {}) {
    const query = new URLSearchParams({
      daemonUrl: daemonServer.url,
      token: VALID_TOKEN,
      ...params,
    });
    for (const [k, v] of [...query.entries()]) {
      if (v === undefined || v === 'undefined') query.delete(k);
    }
    const page = await context.newPage();
    await page.goto(`chrome-extension://${extensionId}/probe/index.html?${query.toString()}`, {
      waitUntil: 'load',
    });
    return page;
  }

  const statusOf = (page) => page.evaluate(() => document.getElementById('status-area')?.innerText ?? '');
  const resultOf = (page) => page.evaluate(() => document.getElementById('result-area')?.innerText.trim() ?? '');

  async function waitForStatus(page, prefix, timeout = 10000) {
    await page.waitForFunction(
      (p) => (document.getElementById('status-area')?.innerText ?? '').startsWith(p),
      prefix,
      { timeout }
    );
    return statusOf(page);
  }

  async function preview(page) {
    await page.click('#preview-button');
    await waitForStatus(page, 'PREVIEWED');
  }

  async function fixtureTabs() {
    return sw.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: ['http://127.0.0.1/*'] });
      return tabs.map((t) => ({ id: t.id, url: t.url }));
    });
  }

  before(async () => {
    if (!fs.existsSync(path.join(extDistDir, 'manifest.json'))) {
      throw new Error(`Extension dist not found at ${extDistDir}. Run 'npm run build' first.`);
    }
    fs.mkdirSync(reportsDir, { recursive: true });

    fixtureServer = await startFixtureServer();
    const chromium = await resolveChromium();

    tempProfileDir = path.join(rootDir, '.switchyard-dev', 'cache', 'tmp', `browser-m04-${Date.now()}`);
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

    sw = context.serviceWorkers()[0];
    if (!sw) {
      sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
    }
    extensionId = sw.url().split('/')[2];
    assert.ok(extensionId, 'extension ID must be discovered');
    allowedOrigins.push(`chrome-extension://${extensionId}`);

    // Real M03 composition root with the real fake driver; only the verified extension origin is allowed.
    driver = new FakePluginDriver();
    daemonServer = await startM03Daemon(
      {
        driver,
        authorize: authorizeM03Fixture,
        coordinator: createInMemoryCoordinator(driver),
        expectedToken: VALID_TOKEN,
        allowedOrigins,
        requestObserver: (o) => observed.push(o),
      },
      0
    );

    // Decoy: a loopback listener that must NEVER receive a request for a forbidden daemon URL.
    decoyServer = http.createServer(async (req, res) => {
      decoyHits.push({ url: req.url, method: req.method, body: await readBody(req) });
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('decoy');
    });
    decoyPort = await listen(decoyServer);

    // Spoof daemon: returns scripted well-formed or malformed responses.
    spoofServer = http.createServer(async (req, res) => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const now = new Date().toISOString();
      const runId = 'run.spoof-1';
      const good = {
        schemaVersion: 1,
        requestId: body.requestId,
        statusCode: 200,
        data: {
          runId,
          status: 'COMPLETED',
          outputSummary: 'SPOOF_OK',
          result: { runId, exitCode: 0, durationMs: 1, outputSummary: 'SPOOF_OK', completedAt: now },
          events: [
            {
              schemaVersion: 1,
              eventId: 'evt.spoof-1',
              runId,
              projectId: body.projectId,
              pluginId: body.pluginId,
              timestamp: now,
              eventKind: 'run_completed',
              payload: {},
            },
          ],
          lifecycleRecord: {
            schemaVersion: 1,
            runId,
            projectId: body.projectId,
            pluginId: body.pluginId,
            operationId: body.operationId,
            idempotencyKey: body.idempotencyKey,
            currentState: 'COMPLETED',
            history: [{ state: 'COMPLETED', timestamp: now }],
            cancellationRacingWithCompletion: false,
          },
        },
      };
      const send = (status, payload, headers = { 'content-type': 'application/json' }) => {
        res.writeHead(status, headers);
        res.end(typeof payload === 'string' ? payload : JSON.stringify(payload));
      };
      const errorEnvelope = (status, correlationId) => ({
        schemaVersion: 1,
        requestId: body.requestId,
        statusCode: status,
        error: {
          schemaVersion: 1,
          errorCode: 'NATIVE_CLI_FAILURE',
          message: 'x',
          correlationId,
          timestamp: now,
        },
      });

      switch (spoofMode) {
        case 'good':
          return send(200, good);
        case 'wrong-request-id':
          return send(200, { ...good, requestId: 'req.some-other-request' });
        case 'run-mismatch':
          good.data.result.runId = 'run.different';
          return send(200, good);
        case 'event-run-mismatch':
          good.data.events[0].runId = 'run.different';
          return send(200, good);
        case 'lifecycle-failed':
          good.data.lifecycleRecord.currentState = 'FAILED';
          return send(200, good);
        case 'nonzero-exit':
          good.data.result.exitCode = 9;
          return send(200, good);
        case 'idempotency-mismatch':
          good.data.lifecycleRecord.idempotencyKey = 'idem.someone-else';
          return send(200, good);
        case 'status-mismatch':
          return send(200, { ...good, statusCode: 502 });
        case 'error-with-success-status':
          return send(200, { ...good, error: errorEnvelope(200, body.requestId).error });
        case 'error-without-error-object':
          return send(502, { schemaVersion: 1, requestId: body.requestId, statusCode: 502 });
        case 'error-correlation-mismatch':
          return send(502, errorEnvelope(502, 'req.some-other-request'));
        case 'bad-schema-version':
          return send(200, { ...good, schemaVersion: 2 });
        case 'non-json':
          return send(200, '<html>not json</html>', { 'content-type': 'text/html' });
        case 'redirect':
          return send(307, '', { location: `http://127.0.0.1:${decoyPort}/redirected` });
        default:
          return send(500, 'unexpected mode');
      }
    });
    spoofPort = await listen(spoofServer);

    // Fixture conversation tab.
    conversationPage = await context.newPage();
    await conversationPage.goto(fixtureServer.url, { waitUntil: 'load' });
    const fixtureText = await conversationPage.evaluate(
      () => document.querySelector('[data-centcom-fixture-message]')?.textContent?.trim()
    );
    assert.equal(fixtureText, SENTINEL);
  });

  after(async () => {
    if (tornDown) return;
    await context?.close().catch(() => {});
    await daemonServer?.close().catch(() => {});
    await fixtureServer?.close().catch(() => {});
    if (decoyServer) await closeServer(decoyServer);
    if (spoofServer) await closeServer(spoofServer);
    if (tempProfileDir && fs.existsSync(tempProfileDir)) {
      fs.rmSync(tempProfileDir, { recursive: true, force: true });
    }
  });

  it('B01: Preview captures the correct fixture text without dispatching', async () => {
    const page = await openProbe({ requestId: 'req.m04-b01' });
    assert.equal(await statusOf(page), 'READY');
    assert.equal(await page.isDisabled('#dispatch-button'), true, 'dispatch disabled before preview');

    const dispatchesBefore = dispatchRequests().length;
    const invocationsBefore = driver.invocationCount;

    await preview(page);

    const previewed = await page.evaluate(() => {
      const el = document.getElementById('preview-area');
      return {
        text: el?.innerText.trim(),
        fingerprint: el?.getAttribute('data-fingerprint'),
        tabId: Number(el?.getAttribute('data-tab-id')),
      };
    });
    assert.equal(previewed.text, SENTINEL);
    assert.equal(
      previewed.fingerprint,
      sha256Fingerprint(previewed.tabId, fixtureServer.url, 'conversation.m03-fixture', SENTINEL),
      'fingerprint must be SHA-256 of JSON [tabId, sourceUrl, conversationId, text]'
    );
    assert.equal(await page.isDisabled('#dispatch-button'), false, 'dispatch enabled after preview');
    assert.equal(await resultOf(page), '', 'preview must not produce a result');

    await new Promise((r) => setTimeout(r, 500));
    assert.equal(dispatchRequests().length, dispatchesBefore, 'preview must not contact the daemon');
    assert.equal(driver.invocationCount, invocationsBefore, 'preview must not invoke the driver');
    await page.close();
  });

  it('B02/B03: explicit Dispatch drives the real worker, content script, HTTP adapter, coordinator and fake driver; literal sentinel returns', async () => {
    const page = await openProbe({ requestId: 'req.m04-b02', idempotencyKey: 'idem.m04-b02' });
    await preview(page);
    const invocationsBefore = driver.invocationCount;
    const dispatchesBefore = dispatchRequests().length;

    await page.click('#dispatch-button');
    assert.equal(await waitForStatus(page, 'SUCCESS'), 'SUCCESS');

    assert.equal(await resultOf(page), `FAKE_OK:${SENTINEL}`, 'B03 literal sentinel output');
    assert.equal(driver.invocationCount, invocationsBefore + 1);
    const sent = dispatchRequests();
    assert.equal(sent.length, dispatchesBefore + 1);

    // Record the headers the real extension actually sent (Origin is a hint, not authentication).
    const headers = sent[sent.length - 1].headers;
    assert.equal(sent[sent.length - 1].origin, `chrome-extension://${extensionId}`, 'worker request carries its extension origin');
    fs.writeFileSync(
      path.join(reportsDir, 'SW-007-M04-observed-extension-headers.json'),
      JSON.stringify(
        {
          note: 'Request headers observed by the daemon for a real extension service-worker POST /v1/dispatch. Origin is NOT authentication.',
          headers,
        },
        null,
        2
      ),
      'utf8'
    );
    await page.close();
  });

  it('B04: modifying fixture text after preview causes stale-selection rejection without contacting the daemon', async () => {
    const page = await openProbe({ requestId: 'req.m04-b04', idempotencyKey: 'idem.m04-b04' });
    await preview(page);
    await conversationPage.evaluate(() => {
      document.querySelector('[data-centcom-fixture-message]').textContent = 'M04_CHANGED_AFTER_PREVIEW';
    });
    const dispatchesBefore = dispatchRequests().length;
    const invocationsBefore = driver.invocationCount;

    await page.click('#dispatch-button');
    const status = await waitForStatus(page, 'ERROR:');
    assert.ok(status.includes('STALE_REQUEST_OR_SELECTION'), status);
    assert.equal(await resultOf(page), '');
    assert.equal(dispatchRequests().length, dispatchesBefore, 'daemon must not be contacted');
    assert.equal(driver.invocationCount, invocationsBefore);
    assert.equal(await page.isDisabled('#dispatch-button'), true, 'stale preview must be re-obtained');

    // A new explicit preview of the changed content authorizes the changed content (and only that).
    await preview(page);
    await page.click('#dispatch-button');
    await waitForStatus(page, 'SUCCESS');
    assert.equal(await resultOf(page), 'FAKE_OK:M04_CHANGED_AFTER_PREVIEW');

    await conversationPage.goto(fixtureServer.url, { waitUntil: 'load' }); // restore fixture
    await page.close();
  });

  it('B05: changing conversation identity, source URL or target tab causes rejection', async () => {
    const dispatchesBefore = dispatchRequests().length;
    const invocationsBefore = driver.invocationCount;

    // (a) Conversation identity changes after preview.
    {
      const page = await openProbe();
      await preview(page);
      await conversationPage.evaluate(() => {
        document
          .querySelector('[data-centcom-fixture-message]')
          .setAttribute('data-centcom-conversation-id', 'conversation.other');
      });
      await page.click('#dispatch-button');
      assert.ok((await waitForStatus(page, 'ERROR:')).includes('STALE_REQUEST_OR_SELECTION'));
      await conversationPage.goto(fixtureServer.url, { waitUntil: 'load' });
      await page.close();
    }

    // (b) Source URL changes after preview.
    {
      const page = await openProbe();
      await preview(page);
      await conversationPage.goto(`${fixtureServer.url}?navigated=1`, { waitUntil: 'load' });
      await page.click('#dispatch-button');
      assert.ok((await waitForStatus(page, 'ERROR:')).includes('STALE_REQUEST_OR_SELECTION'));
      await conversationPage.goto(fixtureServer.url, { waitUntil: 'load' });
      await page.close();
    }

    // (c) Multiple fixture tabs: ambiguity is reported, then an explicit target is preserved.
    {
      const second = await context.newPage();
      await second.goto(fixtureServer.url, { waitUntil: 'load' });
      const tabs = await fixtureTabs();
      assert.equal(tabs.length, 2);

      const ambiguous = await openProbe();
      await ambiguous.click('#preview-button');
      const ambiguousStatus = await waitForStatus(ambiguous, 'PREVIEW_ERROR:');
      assert.ok(ambiguousStatus.includes('AMBIGUOUS_TARGET_TAB'), ambiguousStatus);
      assert.equal(await ambiguous.isDisabled('#dispatch-button'), true);
      await ambiguous.close();

      const [tabA, tabB] = tabs;
      const explicit = await openProbe({ targetTabId: String(tabA.id) });
      await preview(explicit);
      const previewedFingerprint = await explicit.evaluate(
        () => document.getElementById('preview-area')?.getAttribute('data-fingerprint')
      );
      assert.equal(
        previewedFingerprint,
        sha256Fingerprint(tabA.id, tabA.url, 'conversation.m03-fixture', SENTINEL)
      );

      // Same preview fingerprint, but dispatch is aimed at a different tab: rejected before the daemon.
      const swapped = await explicit.evaluate(
        async ({ tabBId, fingerprint, daemonUrl, token }) =>
          chrome.runtime.sendMessage({
            action: 'DISPATCH_FIXTURE_PROMPT',
            daemonUrl,
            token,
            preview: { tabId: tabBId, fingerprint },
          }),
        { tabBId: tabB.id, fingerprint: previewedFingerprint, daemonUrl: daemonServer.url, token: VALID_TOKEN }
      );
      assert.equal(swapped.success, false);
      assert.equal(swapped.errorCode, 'STALE_REQUEST_OR_SELECTION');
      await explicit.close();

      // Target tab closed after preview.
      const closing = await openProbe({ targetTabId: String(tabB.id) });
      await preview(closing);
      await second.close();
      assert.equal((await fixtureTabs()).length, 1, 'the previewed target tab is gone');
      await closing.click('#dispatch-button');
      const closedStatus = await waitForStatus(closing, 'ERROR:');
      assert.ok(closedStatus.includes('STALE_REQUEST_OR_SELECTION'), closedStatus);
      await closing.close();
    }

    assert.equal(dispatchRequests().length, dispatchesBefore, 'no stale/ambiguous attempt may reach the daemon');
    assert.equal(driver.invocationCount, invocationsBefore);
  });

  it('B06: a message from a non-probe extension context is rejected as an unauthorized sender', async () => {
    const dispatchesBefore = dispatchRequests().length;
    const invocationsBefore = driver.invocationCount;

    // An extension-origin document that is NOT the probe page (sender.url differs).
    const intruder = await context.newPage();
    await intruder.goto(`chrome-extension://${extensionId}/probe/main.js`, { waitUntil: 'load' });
    const hasRuntime = await intruder.evaluate(() => typeof chrome?.runtime?.sendMessage === 'function');
    assert.equal(hasRuntime, true, 'extension-origin document must expose chrome.runtime for this check');

    const responses = await intruder.evaluate(async ({ daemonUrl, token }) => {
      const out = [];
      for (const message of [
        { action: 'PREVIEW_FIXTURE_SELECTION' },
        { action: 'DISPATCH_FIXTURE_PROMPT', daemonUrl, token, preview: { tabId: 1, fingerprint: 'x' } },
        { action: 'GET_WORKER_INFO' },
      ]) {
        out.push(await chrome.runtime.sendMessage(message));
      }
      return out;
    }, { daemonUrl: daemonServer.url, token: VALID_TOKEN });

    for (const r of responses) {
      assert.equal(r.success, false);
      assert.equal(r.errorType, 'UNAUTHORIZED_SENDER');
    }
    assert.equal(dispatchRequests().length, dispatchesBefore);
    assert.equal(driver.invocationCount, invocationsBefore);
    await intruder.close();

    // The ordinary fixture web page has no route to the extension at all.
    const pageHasRuntimeApi = await conversationPage.evaluate(() => typeof chrome?.runtime?.sendMessage);
    assert.notEqual(pageHasRuntimeApi, 'function', 'ordinary web page must not expose extension messaging');
  });

  it('B07: external or non-canonical daemon URLs are rejected before any token is transmitted', async () => {
    const page = await openProbe();
    await preview(page);
    const previewed = await page.evaluate(() => {
      const el = document.getElementById('preview-area');
      return {
        tabId: Number(el.getAttribute('data-tab-id')),
        fingerprint: el.getAttribute('data-fingerprint'),
      };
    });

    const forbidden = [
      `http://localhost:${decoyPort}`,
      `http://127.0.0.1:${decoyPort}/evil`,
      `http://127.0.0.1:${decoyPort}/?q=1`,
      `http://127.0.0.1:${decoyPort}/#frag`,
      `http://user:secret@127.0.0.1:${decoyPort}`,
      `https://127.0.0.1:${decoyPort}`,
      `ftp://127.0.0.1:${decoyPort}`,
      `http://127.0.0.2:${decoyPort}`,
      'http://203.0.113.9:80',
      'http://example.com',
      'http://example.com:8080',
      'http://127.0.0.1',
      'http://127.0.0.1:0',
      'http://127.0.0.1:99999',
      'http://127.0.0.1:abc',
      '',
      'not a url',
    ];

    const dispatchesBefore = dispatchRequests().length;
    for (const daemonUrl of forbidden) {
      const response = await page.evaluate(
        async ({ daemonUrl, token, preview }) =>
          chrome.runtime.sendMessage({ action: 'DISPATCH_FIXTURE_PROMPT', daemonUrl, token, preview }),
        { daemonUrl, token: VALID_TOKEN, preview: { tabId: previewed.tabId, fingerprint: previewed.fingerprint } }
      );
      assert.equal(response.success, false, daemonUrl);
      assert.equal(response.errorType, 'INVALID_DAEMON_URL', daemonUrl);
    }
    assert.equal(decoyHits.length, 0, 'the decoy listener must never receive any request or token');
    assert.equal(dispatchRequests().length, dispatchesBefore);

    // Positive control: the canonical decoy URL IS contacted, proving the decoy would have caught a leak.
    const control = await page.evaluate(
      async ({ daemonUrl, token, preview }) =>
        chrome.runtime.sendMessage({ action: 'DISPATCH_FIXTURE_PROMPT', daemonUrl, token, preview }),
      {
        daemonUrl: `http://127.0.0.1:${decoyPort}`,
        token: VALID_TOKEN,
        preview: { tabId: previewed.tabId, fingerprint: previewed.fingerprint },
      }
    );
    assert.equal(control.success, false);
    assert.equal(decoyHits.length, 1, 'canonical loopback URL is reachable (control)');
    assert.ok(decoyHits[0].body.includes(VALID_TOKEN), 'control confirms the token would have been visible to a leak');
    decoyHits.length = 0;
    await page.close();
  });

  it('B08: an invalid fixture token produces a visible authorization failure', async () => {
    const page = await openProbe({ token: 'definitely-wrong-token' });
    await preview(page);
    const invocationsBefore = driver.invocationCount;
    await page.click('#dispatch-button');
    const status = await waitForStatus(page, 'ERROR:');
    assert.ok(status.includes('MISSING_OR_INVALID_AUTHORIZATION'), status);
    assert.ok(status.includes('401'), status);
    assert.equal(await resultOf(page), '');
    assert.equal(driver.invocationCount, invocationsBefore);
    await page.close();
  });

  it('B09: daemon offline produces a visible transport failure', async () => {
    const probe = net.createServer();
    const freePort = await listen(probe);
    await closeServer(probe);
    assert.equal(await connectRefused(freePort), true);

    const page = await openProbe({ daemonUrl: `http://127.0.0.1:${freePort}` });
    await preview(page);
    await page.click('#dispatch-button');
    const status = await waitForStatus(page, 'ERROR:');
    assert.ok(status.includes('TRANSPORT_ERROR'), status);
    assert.ok(status.includes('OFFLINE_OR_UNAVAILABLE_SERVICE'), status);
    assert.equal(await resultOf(page), '');
    await page.close();
  });

  it('B10: malformed or mismatched daemon responses cannot produce SUCCESS', async () => {
    // Control: a fully correlated spoof response is accepted, so the negatives below are meaningful.
    spoofMode = 'good';
    {
      const page = await openProbe({
        daemonUrl: `http://127.0.0.1:${spoofPort}`,
        requestId: 'req.m04-b10-good',
        idempotencyKey: 'idem.m04-b10-good',
      });
      await preview(page);
      await page.click('#dispatch-button');
      assert.equal(await waitForStatus(page, 'SUCCESS'), 'SUCCESS');
      assert.equal(await resultOf(page), 'SPOOF_OK');
      await page.close();
    }

    const modes = [
      'wrong-request-id',
      'run-mismatch',
      'event-run-mismatch',
      'lifecycle-failed',
      'nonzero-exit',
      'idempotency-mismatch',
      'status-mismatch',
      'error-with-success-status',
      'error-without-error-object',
      'error-correlation-mismatch',
      'bad-schema-version',
      'non-json',
      'redirect',
    ];
    for (const mode of modes) {
      spoofMode = mode;
      const page = await openProbe({
        daemonUrl: `http://127.0.0.1:${spoofPort}`,
        requestId: `req.m04-b10-${mode}`,
        idempotencyKey: `idem.m04-b10-${mode}`,
      });
      await preview(page);
      await page.click('#dispatch-button');
      const status = await waitForStatus(page, 'ERROR:');
      assert.notEqual(status, 'SUCCESS', mode);
      assert.equal(await resultOf(page), '', `${mode}: no result may be displayed`);
      assert.ok(!status.includes('SPOOF_OK'), mode);
      await page.close();
    }
    assert.equal(decoyHits.length, 0, 'a redirecting daemon must not cause the request to be replayed elsewhere');
    spoofMode = 'good';
  });

  it('B11: repeated identical dispatches do not cause duplicate fake-driver execution', async () => {
    const page = await openProbe({ requestId: 'req.m04-b11', idempotencyKey: 'idem.m04-b11' });
    await preview(page);
    const invocationsBefore = driver.invocationCount;

    await page.click('#dispatch-button');
    await waitForStatus(page, 'SUCCESS');
    assert.equal(driver.invocationCount, invocationsBefore + 1);

    await page.click('#dispatch-button'); // identical retry
    await waitForStatus(page, 'SUCCESS');
    assert.equal(await resultOf(page), `FAKE_OK:${SENTINEL}`);
    assert.equal(driver.invocationCount, invocationsBefore + 1, 'identical retry must not re-execute');

    // Concurrent identical messages from the probe page.
    const previewed = await page.evaluate(() => {
      const el = document.getElementById('preview-area');
      return { tabId: Number(el.getAttribute('data-tab-id')), fingerprint: el.getAttribute('data-fingerprint') };
    });
    const concurrent = await page.evaluate(
      async ({ daemonUrl, token, preview }) =>
        Promise.all(
          [1, 2, 3].map(() =>
            chrome.runtime.sendMessage({
              action: 'DISPATCH_FIXTURE_PROMPT',
              daemonUrl,
              token,
              preview,
              requestId: 'req.m04-b11-concurrent',
              idempotencyKey: 'idem.m04-b11-concurrent',
            })
          )
        ),
      { daemonUrl: daemonServer.url, token: VALID_TOKEN, preview: previewed }
    );
    assert.ok(concurrent.every((r) => r.success === true));
    assert.equal(new Set(concurrent.map((r) => r.runId)).size, 1, 'all concurrent dispatches share one run');
    assert.equal(driver.invocationCount, invocationsBefore + 2, 'one additional execution for the new logical operation');
    await page.close();
  });

  it('B12: all browser, server and fake-driver processes terminate cleanly', async () => {
    const ports = [daemonServer.port, Number(new URL(fixtureServer.url).port), decoyPort, spoofPort];
    const profileDir = tempProfileDir;

    tornDown = true;
    await context.close();
    await daemonServer.close();
    await fixtureServer.close();
    await closeServer(decoyServer);
    await closeServer(spoofServer);

    for (const port of ports) {
      assert.equal(await connectRefused(port), true, `port ${port} must no longer accept connections`);
    }

    // No Chromium process may remain with this test's isolated profile (silent query, no windows).
    await new Promise((r) => setTimeout(r, 1500));
    const needle = path.basename(profileDir);
    const listing = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | ForEach-Object { $_.CommandLine }",
      ],
      { encoding: 'utf8', windowsHide: true }
    );
    assert.ok(!listing.includes(needle), 'no chrome.exe may still reference the isolated test profile');

    fs.rmSync(profileDir, { recursive: true, force: true });
    assert.equal(fs.existsSync(profileDir), false, 'temporary profile must be removed (inside PROJECT_ROOT)');
  });
});
