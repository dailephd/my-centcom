import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..', '..');
const daemonDir = path.join(rootDir, 'apps', 'daemon');
const realMain = path.join(daemonDir, 'dist', 'bootstrap', 'main.js');

// Project-local scratch area (never the system temp directory).
const scratchRoot = path.join(rootDir, '.switchyard-dev', 'cache', 'tmp', 'm04-spaced-entry');
const spacedMain = path.join(scratchRoot, 'path with spaces', 'apps', 'daemon', 'dist', 'bootstrap', 'main.js');

const LISTEN_RE = /listening at http:\/\/127\.0\.0\.1:(\d+)/;
const children = new Set();

/** Spawns node without a shell and without a console window; the child is tracked for guaranteed cleanup. */
function startNode(args, env = {}) {
  const child = spawn(process.execPath, args, {
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
    // Legacy fixture direct entry requires the explicit two-variable opt-in (SW-034).
    env: { ...process.env, MY_CENTCOM_MODE: 'fixture', MY_CENTCOM_ALLOW_FIXTURE: '1', ...env },
  });
  children.add(child);
  const state = { child, stdout: '', stderr: '', exit: undefined };
  child.stdout.on('data', (d) => (state.stdout += d.toString('utf8')));
  child.stderr.on('data', (d) => (state.stderr += d.toString('utf8')));
  state.exited = new Promise((resolve) => {
    child.once('exit', (code, signal) => {
      state.exit = { code, signal };
      children.delete(child);
      resolve(state.exit);
    });
  });
  return state;
}

function within(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout waiting for ${label}`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function waitForPort(state) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    const match = LISTEN_RE.exec(state.stdout);
    if (match) return Number(match[1]);
    if (state.exit) throw new Error(`daemon exited early: ${JSON.stringify(state.exit)} stderr=${state.stderr}`);
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`daemon did not report a port; stdout=${state.stdout} stderr=${state.stderr}`);
}

function healthCheck(port) {
  return new Promise((resolve, reject) => {
    http
      .get({ host: '127.0.0.1', port, path: '/health', timeout: 3000 }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
      })
      .on('error', reject);
  });
}

function connectOutcome(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port, timeout: 2000 });
    socket.once('connect', () => { socket.destroy(); resolve('connected'); });
    socket.once('timeout', () => { socket.destroy(); resolve('timeout'); });
    socket.once('error', (err) => resolve(err.code ?? 'error'));
  });
}

async function stop(state) {
  if (!state.exit) {
    state.child.kill();
    await within(state.exited, 10000, 'daemon exit');
  }
  return state.exit;
}

/** Removes a junction/link without ever following it into its target. */
function removeScratch() {
  const link = path.join(scratchRoot, 'path with spaces', 'node_modules');
  try {
    if (fs.lstatSync(link).isSymbolicLink()) fs.rmdirSync(link);
  } catch {
    // not present
  }
  fs.rmSync(scratchRoot, { recursive: true, force: true });
}

describe('M04 Windows entry-point readiness (real child processes)', () => {
  before(() => {
    assert.ok(fs.existsSync(realMain), 'daemon must be built (npm run build) before this suite');
    removeScratch();
    const spacedDaemon = path.join(scratchRoot, 'path with spaces', 'apps', 'daemon');
    fs.mkdirSync(spacedDaemon, { recursive: true });
    fs.cpSync(path.join(daemonDir, 'dist'), path.join(spacedDaemon, 'dist'), { recursive: true });
    fs.copyFileSync(path.join(daemonDir, 'package.json'), path.join(spacedDaemon, 'package.json'));
    // Dependency resolution only: a junction to the repository's node_modules (removed link-only afterwards).
    fs.symlinkSync(path.join(rootDir, 'node_modules'), path.join(scratchRoot, 'path with spaces', 'node_modules'), 'junction');
    assert.ok(spacedMain.includes(' '), 'spaced fixture path must contain a space');
  });

  after(() => {
    for (const child of children) child.kill();
    removeScratch();
  });

  it('W01: importing main.js does not start a daemon', async () => {
    const script = `await import(${JSON.stringify(pathToFileURL(realMain).href)}); console.log('IMPORTED_OK');`;
    const state = startNode(['--input-type=module', '-e', script], { PORT: '0' });
    const exit = await within(state.exited, 15000, 'import-only process to exit on its own');
    assert.equal(exit.code, 0, state.stderr);
    assert.match(state.stdout, /IMPORTED_OK/);
    assert.doesNotMatch(state.stdout, /listening at/);
  });

  it('W02/W04/W05/W06: direct execution starts a loopback daemon that reports its port, serves /health and shuts down', async () => {
    const state = startNode([realMain], { PORT: '0' });
    const port = await waitForPort(state);
    assert.ok(port > 0 && port < 65536, 'actual ephemeral port is reported');
    const health = await healthCheck(port);
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'ok');
    await stop(state);
    assert.ok(state.exit, 'process terminated');
    assert.notEqual(await connectOutcome(port), 'connected', 'listener is released after termination');
  });

  it('W03: direct execution from a real project-local path containing spaces starts successfully', async () => {
    const state = startNode([spacedMain], { PORT: '0' });
    try {
      const port = await waitForPort(state);
      assert.equal((await healthCheck(port)).status, 200);
      assert.ok(spacedMain.includes(' '));
      assert.ok(state.child.spawnargs.some((a) => a === spacedMain), 'the script path itself (not only the cwd) contains the spaces');
    } finally {
      await stop(state);
    }
  });

  it('W07: startup and shutdown do not open a visible console window', async () => {
    const state = startNode([realMain], { PORT: '0' });
    try {
      await waitForPort(state);
      if (process.platform === 'win32') {
        const query = spawnSync('tasklist', ['/FI', `PID eq ${state.child.pid}`, '/V', '/FO', 'CSV', '/NH'], {
          shell: false,
          windowsHide: true,
          encoding: 'utf8',
        });
        assert.equal(query.status, 0);
        assert.match(query.stdout, /"N\/A"\s*$/m, `daemon process must own no window: ${query.stdout}`);
      }
      assert.equal(state.child.spawnargs.includes('/c'), false, 'no shell wrapper');
    } finally {
      await stop(state);
    }
  });

  it('W08: startup failure produces a nonzero exit and an observable diagnostic', async () => {
    const blocker = net.createServer();
    await new Promise((resolve) => blocker.listen(0, '127.0.0.1', resolve));
    const busyPort = blocker.address().port;
    try {
      const state = startNode([realMain], { PORT: String(busyPort) });
      const exit = await within(state.exited, 15000, 'failing daemon to exit');
      assert.notEqual(exit.code, 0);
      assert.match(state.stderr, /Startup failure/);
      assert.doesNotMatch(state.stdout, /listening at/);
    } finally {
      await new Promise((resolve) => blocker.close(resolve));
    }
  });
});
