import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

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

const PINNED_PLAYWRIGHT = '1.56.1';
const PINNED_CHROMIUM_REVISION = '1194';

function loadPinnedChromium(packageDir) {
  const packageFile = path.join(packageDir, 'package.json');
  const require = createRequire(packageFile);
  const driver = JSON.parse(fs.readFileSync(packageFile, 'utf8'));
  const coreFile = require.resolve('playwright-core/package.json');
  const core = JSON.parse(fs.readFileSync(coreFile, 'utf8'));
  const browsers = JSON.parse(fs.readFileSync(path.join(path.dirname(coreFile), 'browsers.json'), 'utf8'));
  const browser = browsers.browsers.find(candidate => candidate.name === 'chromium');
  if (driver.version !== PINNED_PLAYWRIGHT || core.version !== driver.version ||
      driver.dependencies?.['playwright-core'] !== core.version || browser?.revision !== PINNED_CHROMIUM_REVISION) {
    throw new Error(`M03 requires Playwright ${PINNED_PLAYWRIGHT}/Chromium ${PINNED_CHROMIUM_REVISION}; incompatible driver/core/browser metadata`);
  }
  // Validate before importing executable driver code; never silently use an
  // unrelated root dependency against the older pinned browser binary.
  return require(packageDir).chromium;
}

async function resolveChromium() {
  const candidates = [
    path.join(rootDir, '.switchyard-dev', 'tools', 'playwright', 'node_modules', 'playwright'),
    path.join(rootDir, 'node_modules', 'playwright'),
  ];
  const rejected = [];
  for (const candidate of candidates) {
    if (!fs.existsSync(path.join(candidate, 'package.json'))) continue;
    try {
      const chromium = loadPinnedChromium(candidate);
      console.log(`M03_PINNED_BROWSER_PAIR playwright=${PINNED_PLAYWRIGHT} chromium=${PINNED_CHROMIUM_REVISION}`);
      return chromium;
    } catch (error) {
      rejected.push(error.message);
    }
  }
  throw new Error(`M03 compatible project-local browser driver unavailable: ${rejected.join('; ')}`);
}

// Real on-disk package metadata establishes the tool contract before any
// browser or driver code can run. These cases do not replace browser assertions.
describe('M03 pinned browser driver ownership', () => {
  function incompatibleFixture(driverVersion, coreVersion, revision, check) {
    const cache = path.join(rootDir, '.switchyard-dev', 'cache', 'tmp');
    fs.mkdirSync(cache, { recursive: true });
    const dir = fs.mkdtempSync(path.join(cache, 'm03-driver-'));
    const modules = path.join(dir, 'node_modules');
    const driver = path.join(modules, 'playwright');
    const core = path.join(modules, 'playwright-core');
    const marker = path.join(dir, 'DRIVER_WAS_LOADED');
    try {
      fs.mkdirSync(driver, { recursive: true });
      fs.mkdirSync(core, { recursive: true });
      fs.writeFileSync(path.join(driver, 'package.json'), JSON.stringify({ name: 'playwright', version: driverVersion, main: 'index.cjs', dependencies: { 'playwright-core': driverVersion } }));
      fs.writeFileSync(path.join(core, 'package.json'), JSON.stringify({ name: 'playwright-core', version: coreVersion }));
      fs.writeFileSync(path.join(core, 'browsers.json'), JSON.stringify({ browsers: [{ name: 'chromium', revision }] }));
      fs.writeFileSync(path.join(driver, 'index.cjs'), `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'loaded'); module.exports = { chromium: {} };`);
      check(driver);
      assert.equal(fs.existsSync(marker), false, 'an incompatible driver is rejected before its code executes');
    } finally {
      assert.ok(path.resolve(dir).startsWith(path.resolve(cache) + path.sep));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('refuses a driver pinned to Chromium 1248 before executable import', () => {
    incompatibleFixture('1.64.1', '1.64.1', '1248', driver => {
      assert.throws(() => loadPinnedChromium(driver), /requires Playwright 1\.56\.1\/Chromium 1194/);
    });
  });

  it('refuses a mismatched core even when browser metadata claims revision 1194', () => {
    incompatibleFixture('1.56.1', '1.64.1', '1194', driver => {
      assert.throws(() => loadPinnedChromium(driver), /incompatible driver\/core\/browser metadata/);
    });
  });
});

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
