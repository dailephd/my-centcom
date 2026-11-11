import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { startM03Daemon } from '../../apps/daemon/dist/bootstrap/main.js';
import { FakePluginDriver } from '../../apps/daemon/dist/plugins/drivers/fakePluginDriver.js';
import { authorizeM03Fixture } from '../../apps/daemon/dist/projects/fixtureAuthorization.js';
import { createInMemoryCoordinator } from '../../apps/daemon/dist/runs/inMemoryCoordinator.js';
import { startFixtureServer } from '../fixtures/staticServer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..', '..');
const extDistDir = path.resolve(rootDir, 'apps', 'extension', 'dist');

// Ensure Playwright uses project-local Chromium installation
process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(
  rootDir,
  '.switchyard-dev',
  'tools',
  'browsers'
);

async function resolveChromium() {
  try {
    const pw = await import('playwright');
    return pw.chromium;
  } catch {
    const localPwPath = path.join(
      rootDir,
      '.switchyard-dev',
      'tools',
      'playwright',
      'node_modules',
      'playwright',
      'index.mjs'
    );
    if (fs.existsSync(localPwPath)) {
      const pw = await import(pathToFileURL(localPwPath).href);
      return pw.chromium;
    }
    const cjsPwPath = path.join(
      rootDir,
      '.switchyard-dev',
      'tools',
      'playwright',
      'node_modules',
      'playwright',
      'index.js'
    );
    const { createRequire } = await import('node:module');
    const require = createRequire(import.meta.url);
    const pw = require(cjsPwPath);
    return pw.chromium;
  }
}

// M04: dispatch requires an explicit preview first. M03 responsibilities are otherwise unchanged.
async function previewSelection(page) {
  await page.click('#preview-button');
  await page.waitForFunction(
    () => document.getElementById('status-area')?.innerText === 'PREVIEWED',
    { timeout: 10000 }
  );
}

describe('M03 Headless Chromium Vertical Slice Suite', () => {
  let daemonServer;
  let fixtureServer;
  let driver;
  let coordinator;
  let context;
  let chromium;
  let tempProfileDir;
  let extensionId;
  let conversationPage;
  const validToken = 'm03-fixture-token-valid';
  const receivedRequests = [];
  const allowedOrigins = [];

  before(async () => {
    // 1. Verify extension dist directory exists
    if (!fs.existsSync(path.join(extDistDir, 'manifest.json'))) {
      throw new Error(`Extension dist not found at ${extDistDir}. Run 'npm run build' first.`);
    }

    // 2. Start daemon server on loopback ephemeral port
    driver = new FakePluginDriver();
    coordinator = createInMemoryCoordinator(driver);
    daemonServer = await startM03Daemon(
      {
        driver,
        authorize: authorizeM03Fixture,
        coordinator,
        expectedToken: validToken,
        // Fail-closed Origin policy: the exact extension origin is added once Chromium reports it.
        allowedOrigins,
        observationHook: (req) => {
          receivedRequests.push(req);
        },
      },
      0
    );

    // 3. Start static fixture server
    fixtureServer = await startFixtureServer();

    // 4. Resolve Playwright Chromium
    chromium = await resolveChromium();

    // 5. Create temporary browser profile
    tempProfileDir = path.join(
      rootDir,
      '.switchyard-dev',
      'cache',
      'tmp',
      `browser-test-${Date.now()}`
    );
    fs.mkdirSync(tempProfileDir, { recursive: true });

    // 6. Launch isolated headless Chromium persistent context
    const chromiumExecutable = path.join(
      rootDir,
      '.switchyard-dev',
      'tools',
      'browsers',
      'chromium-1194',
      'chrome-win',
      'chrome.exe'
    );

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

    // 7. Locate extension service worker
    let sw = context.serviceWorkers()[0];
    if (!sw) {
      try {
        sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
      } catch (error) {
        // Preserve the original failure. Native registration state distinguishes a
        // missing extension from a registered but inactive or unobserved worker.
        const diagnostic = { workers: context.serviceWorkers().map(worker => worker.url()), registrations: [], versions: [], errors: [] };
        let session;
        let guard;
        try {
          await Promise.race([
            (async () => {
              const page = context.pages()[0] ?? await context.newPage();
              session = await context.newCDPSession(page);
              session.on('ServiceWorker.workerRegistrationUpdated', event => diagnostic.registrations.push(...event.registrations));
              session.on('ServiceWorker.workerVersionUpdated', event => diagnostic.versions.push(...event.versions));
              session.on('ServiceWorker.workerErrorReported', event => diagnostic.errors.push(event.errorMessage));
              await session.send('ServiceWorker.enable');
              await new Promise(resolve => setTimeout(resolve, 100));
            })(),
            new Promise((_, reject) => { guard = setTimeout(() => reject(new Error('diagnostic deadline')), 2000); }),
          ]);
        } catch (diagnosticError) {
          diagnostic.captureError = diagnosticError.message;
        } finally {
          clearTimeout(guard);
          if (session) await session.detach().catch(() => {});
        }
        console.error('M03_WORKER_STARTUP_DIAGNOSTIC', JSON.stringify(diagnostic));
        throw error;
      }
    }
    const swUrl = sw.url();
    extensionId = swUrl.split('/')[2];
    assert.ok(extensionId, 'Extension ID must be discovered from registered service worker');
    allowedOrigins.push(`chrome-extension://${extensionId}`);

    // 8. Open fixture conversation page in background tab
    conversationPage = await context.newPage();
    await conversationPage.goto(fixtureServer.url, { waitUntil: 'load' });
    const fixtureText = await conversationPage.evaluate(() => {
      const el = document.querySelector('[data-centcom-fixture-message]');
      return el?.textContent?.trim();
    });
    assert.equal(fixtureText, 'M03_SENTINEL_ALPHA');
  });

  after(async () => {
    if (context) {
      await context.close().catch(() => {});
    }
    if (daemonServer) {
      await daemonServer.close().catch(() => {});
    }
    if (fixtureServer) {
      await fixtureServer.close().catch(() => {});
    }
    if (tempProfileDir && fs.existsSync(tempProfileDir)) {
      try {
        fs.rmSync(tempProfileDir, { recursive: true, force: true });
      } catch {
        // Ignored if locked by OS
      }
    }
  });

  it('1. Service worker executes and registers ServiceWorkerGlobalScope', async () => {
    const sw = context.serviceWorkers()[0];
    assert.ok(sw, 'Service worker must be registered in browser context');
    assert.ok(sw.url().startsWith(`chrome-extension://${extensionId}/`));
  });

  it('2. Content script captures fixture sentinel and explicit click drives full vertical slice', async () => {
    // Open probe page in new tab
    const probePage = await context.newPage();
    const probeUrl = `chrome-extension://${extensionId}/probe/index.html?daemonUrl=${daemonServer.url}&token=${validToken}&requestId=req.m03-vert-001`;
    await probePage.goto(probeUrl, { waitUntil: 'load' });

    // Verify initial idle state: no automatic submission occurs
    const initialResult = await probePage.evaluate(
      () => document.getElementById('result-area')?.innerText.trim()
    );
    assert.equal(initialResult, '', 'Probe page must not automatically dispatch on load');

    const initialStatus = await probePage.evaluate(
      () => document.getElementById('status-area')?.innerText.trim()
    );
    assert.equal(initialStatus, 'READY');

    // Perform explicit user preview, then explicit dispatch click
    await previewSelection(probePage);
    await probePage.click('#dispatch-button');

    // Wait for success status
    await probePage.waitForFunction(
      () => document.getElementById('status-area')?.innerText === 'SUCCESS',
      { timeout: 10000 }
    );

    // Verify exact expected sentinel output
    const observedResult = await probePage.evaluate(
      () => document.getElementById('result-area')?.innerText.trim()
    );
    assert.equal(observedResult, 'FAKE_OK:M03_SENTINEL_ALPHA');

    // Verify driver executed exactly once
    assert.equal(driver.invocationCount, 1, 'Fake driver must execute exactly once');

    // Verify Fastify endpoint received the request with correlated requestId
    assert.equal(receivedRequests.length, 1);
    assert.equal(receivedRequests[0].requestId, 'req.m03-vert-001');

    await probePage.close();
  });

  it('3. Invalid authorization token fails gracefully without driver execution', async () => {
    const probePage = await context.newPage();
    const badProbeUrl = `chrome-extension://${extensionId}/probe/index.html?daemonUrl=${daemonServer.url}&token=bad-invalid-token`;
    await probePage.goto(badProbeUrl, { waitUntil: 'load' });

    const countBefore = driver.invocationCount;

    await previewSelection(probePage);
    await probePage.click('#dispatch-button');

    await probePage.waitForFunction(
      () => document.getElementById('status-area')?.innerText.startsWith('ERROR:'),
      { timeout: 10000 }
    );

    const errorStatus = await probePage.evaluate(
      () => document.getElementById('status-area')?.innerText
    );
    assert.ok(errorStatus.includes('MISSING_OR_INVALID_AUTHORIZATION'));
    assert.equal(driver.invocationCount, countBefore, 'Driver count must not increase on rejected auth');

    await probePage.close();
  });

  it('4. Daemon offline target surfaces cleanly as transport error', async () => {
    const probePage = await context.newPage();
    const offlinePort = daemonServer.port === 59871 ? 59872 : 59871;
    const offlineProbeUrl = `chrome-extension://${extensionId}/probe/index.html?daemonUrl=http://127.0.0.1:${offlinePort}&token=${validToken}`;
    await probePage.goto(offlineProbeUrl, { waitUntil: 'load' });

    await previewSelection(probePage);
    await probePage.click('#dispatch-button');

    await probePage.waitForFunction(
      () => document.getElementById('status-area')?.innerText.startsWith('ERROR:'),
      { timeout: 10000 }
    );

    const errorStatus = await probePage.evaluate(
      () => document.getElementById('status-area')?.innerText
    );
    assert.ok(
      errorStatus.includes('TRANSPORT_ERROR') ||
      errorStatus.includes('OFFLINE_OR_UNAVAILABLE_SERVICE') ||
      errorStatus.includes('Failed to fetch') ||
      errorStatus.includes('fetch failed')
    );

    await probePage.close();
  });
});
