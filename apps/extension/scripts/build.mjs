import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(__dirname, '..');
const distDir = path.join(extRoot, 'dist');

const args = process.argv.slice(2);
const secure = args.includes('--secure');
if (args.some((a) => a !== '--secure')) {
  console.error('[extension:build] Unknown argument. Only --secure is supported.');
  process.exit(2);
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
