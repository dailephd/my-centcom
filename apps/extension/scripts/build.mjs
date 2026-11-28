import crypto from 'node:crypto';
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
// SW-062 (secure builds only): the one-time setup builds the INSTALLED extension into <root>/.switchyard-data/centcom-extension with a pinned manifest "key"
// (base64 DER public key) so the extension id is stable and the native host manifest can name exactly that one origin. A key never widens a permission.
const keyArg = args.find((a) => a.startsWith('--manifest-key='));
const installArg = args.find((a) => a === '--install');
if (args.some((a) => a !== '--secure' && a !== outArg && a !== testOriginArg && a !== keyArg && a !== installArg) || ((outArg !== undefined || testOriginArg !== undefined || keyArg !== undefined || installArg !== undefined) && !secure) || (testOriginArg !== undefined && outArg === undefined) || (installArg !== undefined && (outArg !== undefined || testOriginArg !== undefined || keyArg === undefined))) {
  console.error('[extension:build] Unknown argument. Only --secure, (with --secure) --out-dir=<path>, (with --out-dir) --capture-test-origin=http://127.0.0.1:<port>, --manifest-key=<base64>, and (with --manifest-key, alone) --install are supported.');
  process.exit(2);
}
const manifestKey = keyArg === undefined ? undefined : keyArg.slice('--manifest-key='.length);
if (manifestKey !== undefined && !/^[A-Za-z0-9+/]{200,1200}={0,2}$/.test(manifestKey)) {
  console.error('[extension:build] --manifest-key must be a base64 DER SubjectPublicKeyInfo.');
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
if (installArg !== undefined) distDir = path.join(projectRoot, '.switchyard-data', 'centcom-extension');

/**
 * SW-065 build identity: a digest of every source that goes into the secure bundle. It is stamped into manifest.version_name ("<manifest version> build <12 hex>"),
 * which Chrome shows in chrome://extensions and the worker/panel report in diagnostics, so "which build actually ran" is never a guess. The SAME
 * algorithm is apps/daemon/src/bootstrap/installLayout.ts extensionSourceId(): `npm run centcom -- status` compares the installed build with the tree.
 */
function extensionSourceId() {
  const files = [path.join(extRoot, 'manifest.secure.json'), path.join(extRoot, 'scripts', 'build.mjs')];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.isFile()) files.push(p); } };
  walk(path.join(extRoot, 'src'));
  walk(path.join(projectRoot, 'packages', 'contracts', 'src'));
  const h = crypto.createHash('sha256');
  for (const f of files.map((p) => ({ p, rel: path.relative(projectRoot, p).split(path.sep).join('/') })).sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))) {
    // CRLF is hashed as LF: a Git checkout with autocrlf must not make an identical source look like a different build
    h.update(`${f.rel}\n${crypto.createHash('sha256').update(Buffer.from(fs.readFileSync(f.p).toString('latin1').replace(/\r\n/g, '\n'), 'latin1')).digest('hex')}\n`);
  }
  return h.digest('hex').slice(0, 12);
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
  const manifest = JSON.parse(fs.readFileSync(path.join(extRoot, 'manifest.secure.json'), 'utf8'));
  if (manifestKey !== undefined) manifest.key = manifestKey;
  manifest.version_name = `${manifest.version} build ${extensionSourceId()}`;
  fs.writeFileSync(path.join(distDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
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
