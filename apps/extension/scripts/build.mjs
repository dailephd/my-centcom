import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(__dirname, '..');
const projectRoot = path.resolve(extRoot, '..', '..');

const args = process.argv.slice(2);
const secure = args.includes('--secure');
// Optional (secure builds only): write to a task-local directory under .switchyard-dev/cache/ so a test can build the secure variant
// WITHOUT replacing the default fixture build in dist/ that other suites load in parallel.
const outArg = args.find((a) => a.startsWith('--out-dir='));
// Optional (secure TEST builds only, requires --out-dir): ONE extra exact capture origin for a synthetic local page. The production secure
// build allows exactly https://chatgpt.com. There is no wildcard and no runtime way to widen this list.
const testOriginArg = args.find((a) => a.startsWith('--capture-test-origin='));
if (args.some((a) => a !== '--secure' && a !== outArg && a !== testOriginArg) || ((outArg !== undefined || testOriginArg !== undefined) && !secure) || (testOriginArg !== undefined && outArg === undefined)) {
  console.error('[extension:build] Unknown argument. Only --secure, (with --secure) --out-dir=<path> and (with --out-dir) --capture-test-origin=http://127.0.0.1:<port> are supported.');
  process.exit(2);
}
const captureOrigins = ['https://chatgpt.com'];
if (testOriginArg !== undefined) {
  const origin = testOriginArg.slice('--capture-test-origin='.length);
  if (!/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(origin)) {
    console.error('[extension:build] --capture-test-origin must be exactly http://127.0.0.1:<port>.');
    process.exit(2);
  }
  captureOrigins.push(origin);
}
let distDir = path.join(extRoot, 'dist');
if (outArg !== undefined) {
  const requested = path.resolve(outArg.slice('--out-dir='.length));
  const allowedRoot = path.join(projectRoot, '.switchyard-dev', 'cache') + path.sep;
  if (!requested.toLowerCase().startsWith(allowedRoot.toLowerCase()) || requested.split(path.sep).includes('..')) {
    console.error('[extension:build] --out-dir must be a directory under .switchyard-dev/cache/.');
    process.exit(2);
  }
  distDir = requested;
}

/**
 * Explicit opt-in secure control build: ONE service worker (secureWorker.ts) plus the side panel page.
 * It replaces dist/ completely; the default build remains the unchanged M03/M04 fixture extension.
 */
async function buildSecure() {
  console.log('[extension:build] Building secure control extension (--secure)...');
  if (fs.existsSync(distDir)) {
    fs.rmSync(distDir, { recursive: true, force: true });
  }
  fs.mkdirSync(path.join(distDir, 'sidepanel'), { recursive: true });

  await esbuild.build({
    entryPoints: [path.join(extRoot, 'src', 'background', 'secureWorker.ts')],
    outfile: path.join(distDir, 'background.js'),
    bundle: true,
    format: 'esm',
    target: 'es2022',
    platform: 'browser',
    define: { __CAPTURE_ORIGINS__: JSON.stringify(captureOrigins) },
  });
  await esbuild.build({
    entryPoints: [path.join(extRoot, 'src', 'sidepanel', 'main.ts')],
    outfile: path.join(distDir, 'sidepanel', 'main.js'),
    bundle: true,
    format: 'esm',
    target: 'es2022',
    platform: 'browser',
  });
  fs.copyFileSync(path.join(extRoot, 'manifest.secure.json'), path.join(distDir, 'manifest.json'));
  fs.copyFileSync(
    path.join(extRoot, 'src', 'sidepanel', 'index.html'),
    path.join(distDir, 'sidepanel', 'index.html')
  );
  console.log('[extension:build] Secure bundle built successfully at', distDir);
}

async function build() {
  if (secure) {
    return buildSecure();
  }
  console.log('[extension:build] Building Manifest V3 extension bundle...');

  if (fs.existsSync(distDir)) {
    fs.rmSync(distDir, { recursive: true, force: true });
  }
  fs.mkdirSync(distDir, { recursive: true });
  fs.mkdirSync(path.join(distDir, 'probe'), { recursive: true });

  // 1. Bundle Background Service Worker (ESM module)
  await esbuild.build({
    entryPoints: [path.join(extRoot, 'src', 'background', 'serviceWorker.ts')],
    outfile: path.join(distDir, 'background.js'),
    bundle: true,
    format: 'esm',
    target: 'es2022',
    platform: 'browser',
    sourcemap: true,
  });

  // 2. Bundle Content Script (IIFE module for sandbox isolation)
  await esbuild.build({
    entryPoints: [path.join(extRoot, 'src', 'content', 'captureSelection.ts')],
    outfile: path.join(distDir, 'content.js'),
    bundle: true,
    format: 'iife',
    target: 'es2022',
    platform: 'browser',
    sourcemap: true,
  });

  // 3. Bundle Probe Page Controller (ESM module)
  await esbuild.build({
    entryPoints: [path.join(extRoot, 'src', 'probe', 'main.ts')],
    outfile: path.join(distDir, 'probe', 'main.js'),
    bundle: true,
    format: 'esm',
    target: 'es2022',
    platform: 'browser',
    sourcemap: true,
  });

  // 4. Copy manifest.m03.json -> dist/manifest.json
  fs.copyFileSync(
    path.join(extRoot, 'manifest.m03.json'),
    path.join(distDir, 'manifest.json')
  );

  // 5. Copy probe/index.html -> dist/probe/index.html
  fs.copyFileSync(
    path.join(extRoot, 'src', 'probe', 'index.html'),
    path.join(distDir, 'probe', 'index.html')
  );

  console.log('[extension:build] Bundle built successfully at', distDir);
}

build().catch((err) => {
  console.error('[extension:build] Build failed:', err);
  process.exit(1);
});
