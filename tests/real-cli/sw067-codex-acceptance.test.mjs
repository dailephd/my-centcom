import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import { startSecureDaemon } from '../../apps/daemon/dist/bootstrap/secureMain.js';
import { assertOrInitializePrivateDataRoot } from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';
import { installPaths, daemonTreeDigest, sha256File, HOST_VERSION } from '../../apps/daemon/dist/bootstrap/installLayout.js';
import { callNativeHost, createScratchProject, stageBenignScript, writeHostFiles, confirm } from '../../apps/daemon/dist/bootstrap/setup.js';
import { windowsDpapi } from '../../apps/daemon/dist/storage/protectedSecrets.js';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { REVIEWED_AGENT_BUILDS, stagedDirOf, stagedEntrypointOf, verifyTree, stageProjectReadAdapter, stageMcpOnlyModelCatalog } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { findGit, PRODUCTION_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { assessTaskVerdict, predictCodexUnmatchedCommand, codexInnerSandboxCanStart } from '../../apps/daemon/dist/runtime/executionDiagnostics.js';
import { assessProjectReadAudit, validateRelativePath } from '../../apps/daemon/dist/context/projectReadService.js';
import { createAcceptanceRecorder, capabilityRunGate, assessDisposableAcceptanceScope } from '../fixtures/sw071AcceptanceRecorder.mjs';

/**
 * SW-067 REAL CODEX ACCEPTANCE (opt-in; deliberately NOT under the `npm test` globs). Run it explicitly:
 *   node --test tests/real-cli/sw067-codex-acceptance.test.mjs                       NON-model phases: staged-tree identity, restricted-identity boundary probe, scratch Git evidence
 *   SW076_MODEL=1 SW076_AUTHORIZATION=<fresh user authorization> node --test tests/real-cli/sw067-codex-acceptance.test.mjs   adds the ONE authorized MCP-based model run (SW-076).
 * SW-076: the SW-067..071 SHELL-inspection model path is REMOVED from this file (that capability stays BLOCKED); the model section now uses the MCP-only profile and its own capability gate.
 * The environment is the SW-062/065 integrated one: the REAL native host process, a DETACHED daemon, SQLite, DPAPI, the restricted Job supervisor and the REAL
 * bundled worker (the `chrome` object is emulated at its API boundary). The agent is the staged, digest-pinned Codex 0.167.0 in a disposable repository.
 * NOT covered here: physical Chrome, chatgpt.com, the Windows OS clipboard.
 */

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const ext = path.join(ROOT, 'apps', 'extension');
const PARENT = path.join(ROOT, '.switchyard-data', 'sw067');
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw067', 'run');
const EXT_ID = 'k'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const PANEL = `${ORIGIN}/sidepanel/index.html`;
const SENDER = Object.freeze({ id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 0 });
const PLUGIN = 'plugin.sw067probe';
const CODEX_PLUGIN = 'plugin.sw067codex';
const CODEX_OP = 'op.exec';
const OP = 'op.echo';
const PROJECT = 'project.b08';
const SRC = 'https://chatgpt.com/c/b08-conversation';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const id = crypto.randomBytes(4).toString('hex');
const TEST_START = Date.now();

let STAGED_EXE;
let dataRoot, paths, dbFile, secret, installation, projectRoot, repoToken, scratchHead;
const hostCalls = [];
let retainScratch = false; // SW-071: set before a model-backed launch; the data root (ledger, immutable result) and the repository are then KEPT, never deleted by acceptance

async function openLedger() {
  for (let i = 0; ; i += 1) { try { return new SqliteLedger(dbFile); } catch (e) { if (i >= 20) throw e; await sleep(250); } }
}
const raw = (sql, ...a) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...a).map((r) => ({ ...r })); } finally { db.close(); } };
const launches = () => raw('SELECT COUNT(*) n FROM run_launches')[0].n;
const runs = () => raw('SELECT COUNT(*) n FROM run_intents')[0].n;
const runtime = () => { try { return JSON.parse(fs.readFileSync(path.join(dataRoot, 'run', 'daemon.json'), 'utf8')); } catch { return undefined; } };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
async function killDaemon() {
  const r = runtime();
  if (r && alive(r.pid)) { process.kill(r.pid); for (let i = 0; i < 50 && alive(r.pid); i += 1) await sleep(100); }
  await sleep(700); // Windows releases the dead process's file handles (WAL/SHM) shortly after it is reported gone
  fs.rmSync(path.join(dataRoot, 'run', 'daemon.json'), { force: true });
  fs.rmSync(path.join(dataRoot, 'run', 'daemon.lock'), { force: true });
}

function writeConfig(over = {}, macSecret = secret) {
  const now = new Date().toISOString();
  const node = fs.realpathSync.native(process.execPath);
  return writeHostFiles(paths, {
    schemaVersion: 1, hostVersion: HOST_VERSION, installationId: installation.installationId, extensionId: EXT_ID, extensionOrigin: ORIGIN, projectRoot: ROOT, dataRoot,
    nodeExe: node, nodeSha256: sha256File(node), daemonEntry: paths.daemonEntry, daemonTreeSha256: daemonTreeDigest(ROOT),
    approvedProject: { projectId: PROJECT, root: projectRoot }, devSmokeProfiles: true, protectedSecretB64: windowsDpapi.protect(Buffer.from(secret, 'utf8')).toString('base64'),
    createdAt: now, updatedAt: now, ...over,
  }, macSecret);
}

// ---------------------------------------------------------------------------------------------------------------------------------------------
// The worker under a Chromium-like `chrome` boundary
// ---------------------------------------------------------------------------------------------------------------------------------------------
const BUNDLE = buildSync({ entryPoints: [path.join(ext, 'src', 'background', 'secureWorker.ts')], bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022', logLevel: 'silent' }).outputFiles[0].text;

function makeWorker(opts = {}) {
  const st = { listener: undefined, clicked: undefined, tabs: new Map(), injections: [], lastError: undefined, panelsOpened: 0 };
  const runtimeApi = {
    id: EXT_ID,
    getURL: (p) => `${ORIGIN}/${String(p).replace(/^\//, '')}`,
    onMessage: { addListener: (fn) => { st.listener = fn; } },
    getManifest: () => ({ version: '0.3.0' }),
    get lastError() { return st.lastError; },
    sendNativeMessage: (name, msg, cb) => {
      hostCalls.push({ name, type: msg?.type });
      if (opts.nativeError) { st.lastError = { message: opts.nativeError }; cb(undefined); st.lastError = undefined; return; }
      callNativeHost(paths.nativeHostEntry, opts.configPath ?? paths.hostConfig, opts.callerOrigin ?? ORIGIN, msg).then((r) => cb(r), () => { st.lastError = { message: 'Native host has exited.' }; cb(undefined); st.lastError = undefined; });
    },
  };
  const chrome = {
    runtime: runtimeApi,
    sidePanel: { setPanelBehavior: () => Promise.resolve(), open: () => { st.panelsOpened += 1; return Promise.resolve(); } },
    action: { onClicked: { addListener: (fn) => { st.clicked = fn; } } },
    tabs: { get: async (tabId) => { const t = st.tabs.get(tabId); if (!t) throw new Error('No tab'); return { id: tabId, windowId: t.windowId, active: t.active, url: t.granted ? t.url : undefined }; } },
    scripting: {
      executeScript: async ({ target, func, args }) => {
        const t = st.tabs.get(target.tabId);
        if (!t || !t.granted) throw new Error('Cannot access contents of the page');
        st.injections.push({ func: func.name, args });
        if (func.name === 'captureInPage') {
          const base = { href: t.url, origin: new URL(t.url).origin, nonce: t.nonce, isTop: true };
          return [{ frameId: 0, documentId: t.documentId, result: t.selection ? { ok: true, text: t.selection, ...base } : { ok: false, code: 'EMPTY_SELECTION', ...base } }];
        }
        if (func.name === 'insertInPage') {
          if (args[1] !== t.nonce) return [{ frameId: 0, documentId: t.documentId, result: { ok: false, code: 'DOCUMENT_CHANGED' } }];
          if (t.insertResult) return [{ frameId: 0, documentId: t.documentId, result: t.insertResult }]; // SW-065: what a refusing live editor reports
          if (t.composer) return [{ frameId: 0, documentId: t.documentId, result: { ok: false, code: 'COMPOSER_NOT_EMPTY' } }];
          t.composer = args[0];
          return [{ frameId: 0, documentId: t.documentId, result: { ok: true, readback: args[0], editor: t.editor ?? 'TEXTAREA' } }];
        }
        throw new Error('unexpected injection ' + func.name);
      },
    },
  };
  // Chromium attaches the exact extension Origin to the worker's JSON POSTs; Node's fetch does not, so the boundary adds it (and nothing else).
  const browserFetch = (url, init = {}) => { const { cache: _c, credentials: _cr, ...rest } = init; return fetch(url, { ...rest, headers: { ...(init.headers ?? {}), origin: ORIGIN } }); };
  const sandbox = { chrome, fetch: browserFetch, URL, AbortSignal, TextDecoder, TextEncoder, Response, crypto: globalThis.crypto, Date, console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout };
  vm.createContext(sandbox);
  vm.runInContext(BUNDLE, sandbox);
  const send = (message, sender = SENDER) => new Promise((resolve) => { st.listener(message, sender, (r) => resolve(JSON.parse(JSON.stringify(r)))); });
  const tab = (tabId, t) => st.tabs.set(tabId, { windowId: 1, active: true, granted: true, url: SRC, documentId: `DOC${tabId}A`, nonce: `nonce-${tabId}-a`, ...t });
  const click = async (tabId) => { st.clicked({ id: tabId }); await sleep(10); };
  const workflow = async (waitMs = 0, since = -1) => { const r = await send({ type: 'GET_WORKFLOW', sinceVersion: since, waitMs }); assert.equal(r.ok, true, JSON.stringify(r)); return r.view; };
  /** Follows the push channel (bounded long-poll) until a phase is reached. No "check status" step exists. */
  const until = async (phases, ms = 90000) => {
    const seen = []; let v = await workflow(); const end = Date.now() + ms;
    for (;;) { if (seen.at(-1) !== v.phase) seen.push(v.phase); if (phases.includes(v.phase)) return { v, seen }; if (Date.now() > end) throw new Error(`timeout; seen ${seen.join('>')} problem=${v.problem?.code}`); v = await workflow(20000, v.version); }
  };
  return { st, send, tab, click, workflow, until };
}

before(async () => {
  assert.equal(process.platform, 'win32');
  fs.mkdirSync(PARENT, { recursive: true }); fs.mkdirSync(SCRATCH, { recursive: true });
  dataRoot = path.join(PARENT, `run-${id}`);
  assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot });
  paths = installPaths(ROOT, dataRoot);
  dbFile = path.join(dataRoot, 'secure-ledger.db');
  projectRoot = createScratchProject(path.join(SCRATCH, `project-${id}`));
  const script = stageBenignScript(ROOT, path.join(SCRATCH, `benign-${id}`));
  const probeScript = path.join(path.dirname(script), 'sw067BoundaryProbe.mjs');
  fs.copyFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw067BoundaryProbe.mjs'), probeScript); // inherits the restricted READ grant of the staged directory
  // The disposable repository: harmless synthetic content with a per-run random token the model can only learn by reading the repository.
  const qtys = new Set(); while (qtys.size < 6) qtys.add(1 + crypto.randomInt(0, 999));
  const invRows = [...qtys].map((q, k) => ({ name: ['bolt', 'washer', 'gasket', 'rivet', 'spring', 'clamp'][k] + '-' + crypto.randomBytes(2).toString('hex'), qty: q, token: 'TOK-' + crypto.randomBytes(24).toString('hex') }));
  repoToken = invRows.reduce((a, b) => (b.qty > a.qty ? b : a)).token;
  const g = (...a) => execFileSync(findGit(), a, { cwd: projectRoot, windowsHide: true, shell: false, encoding: 'utf8' }).trim();
  fs.writeFileSync(path.join(projectRoot, 'inventory.txt'), 'item,quantity,token\n' + invRows.map((r) => `${r.name},${r.qty},${r.token}`).join('\n') + '\n');
  g('add', 'inventory.txt'); g('-c', 'user.name=sw067', '-c', 'user.email=sw067@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'add inventory');
  scratchHead = g('rev-parse', 'HEAD');
  const d = await startSecureDaemon({ projectRoot: ROOT, dataRoot, approvedProject: { projectId: PROJECT, root: projectRoot }, devSmokeProfiles: true, port: 0 });
  try {
    await d.provisionedActions.provisionOperation({ pluginId: PLUGIN, operationId: OP, profileId: 'reference-script-stdin', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: probeScript });
    STAGED_EXE = stagedEntrypointOf(path.join(ROOT, '.switchyard-data', 'agents'), REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64']);
    await d.provisionedActions.provisionOperation({ pluginId: CODEX_PLUGIN, operationId: CODEX_OP, profileId: 'codex-exec-readonly-stdin', executablePath: STAGED_EXE });
    installation = d.authority.createInstallation(ORIGIN);
    secret = installation.secret;
    const exp = new Date(Date.now() + 3600e3);
    d.authority.grantOperation(installation.principalId, PROJECT, PLUGIN, OP, 'read', exp, true, 'RUN_CLICK');
    d.authority.grantOperation(installation.principalId, PROJECT, CODEX_PLUGIN, CODEX_OP, 'read', exp, true, 'RUN_CLICK');
  } finally { await d.close(); }
  writeConfig();
});

after(async () => {
  await killDaemon();
  await sleep(800);
  if (retainScratch) return; // SW-071: evidence must outlive a failed run; removal is the deliberate cleanup operation (node tests/fixtures/sw071AcceptanceRecorder.mjs cleanup <label> DELETE-SCRATCH-ONLY)
  for (const d of [dataRoot, path.join(SCRATCH, `project-${id}`), path.join(SCRATCH, `benign-${id}`)]) { try { fs.rmSync(d, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 }); } catch { /* reported by the next run */ } }
});


const MODEL = process.env.SW076_MODEL === '1';
const EVIDENCE_DIR = path.join(ROOT, '.switchyard-dev', 'cache', 'sw067');
const MODEL_COUNT_FILE = path.join(PARENT, 'sw076-model-run-count.txt'); // persists across runs: ONE authorized SW-076 model-backed run in total (the SW-070 counter is history)
const BUILD = REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64'];
const AGENTS_ROOT = () => path.join(ROOT, '.switchyard-data', 'agents');
const homeBase = () => path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home', CODEX_PLUGIN);
const git = (...a) => execFileSync(findGit(), a, { cwd: projectRoot, windowsHide: true, shell: false, encoding: 'utf8' }).trim();
const DENIED = /^DENIED:(EPERM|EACCES)$/;
const SW073 = process.env.SW073_STAGE === '1'; // opt-in, NON-model: Win32 stage probe replaying Codex's legacy sandbox steps under the restricted identity
const SW072 = process.env.SW072_SANDBOX === '1'; // opt-in, NON-model: Codex's own Windows sandbox experiment under the restricted identity (confined to task-owned paths)
/** icacls /save of a directory tree as Map<path, sddl>: the "original permissions" record, compared after the experiment to prove nothing outside the disposable home changed. */
/** Compiles the SW-073 stage probe with the in-box C# compiler and stages it in the restricted-readable benign directory (never anywhere else). */
function stageProbePath() {
  const out = path.join(SCRATCH, 'benign-' + id, 'sw073probe.exe');
  execFileSync(path.join(process.env.SystemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'), ['/nologo', '/target:exe', '/platform:x64', '/optimize+', '/out:' + out, path.join(ROOT, 'tests', 'fixtures', 'sw073NestedSandboxProbe.cs')], { windowsHide: true, stdio: 'ignore' });
  return out;
}
function aclSnapshot(dir) {
  const f = path.join(SCRATCH, 'acl-' + crypto.randomBytes(3).toString('hex') + '.txt');
  execFileSync(path.join(process.env.SystemRoot, 'System32', 'icacls.exe'), [dir, '/save', f, '/t', '/c'], { windowsHide: true, stdio: 'ignore' });
  const lines = fs.readFileSync(f, 'utf16le').split(/\r?\n/); fs.rmSync(f, { force: true });
  const m = new Map(); let last = null;
  for (const l of lines) { if (/^[DOGS]:/.test(l) && last !== null) { m.set(last.toLowerCase(), l); last = null; } else if (l.trim()) last = l; }
  return m;
}
/** Opens the machine-global NUL device with READ_CONTROL|WRITE_DAC (open only, nothing is changed): the legacy Windows sandbox tries to add an ACE there; if the open is denied that attempt is a no-op. */
function nulWriteDacOpen() {
  const cs = 'using System; using System.Runtime.InteropServices; public static class N { [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t); [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h); public static string T() { IntPtr h = CreateFileW(@"\\\\.\\NUL", 0x60000, 3, IntPtr.Zero, 3, 0x80, IntPtr.Zero); if (h == (IntPtr)(-1) || h == IntPtr.Zero) return "DENIED"; CloseHandle(h); return "OPENED"; } }';
  const file = path.join(SCRATCH, 'nul-probe.ps1');
  fs.writeFileSync(file, "Add-Type -TypeDefinition @'\n" + cs + "\n'@\n[N]::T()\n");
  try { return execFileSync(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file], { windowsHide: true, encoding: 'utf8' }).trim(); } finally { fs.rmSync(file, { force: true }); }
}

describe('SW-067 staged Codex identity and the restricted-identity execution boundary (no model)', () => {
  it('the staged tree is exactly the reviewed build: every file digest, exact file set, no links, entrypoint = the provisioned executable', () => {
    const dir = stagedDirOf(AGENTS_ROOT(), BUILD.id);
    assert.deepEqual(verifyTree(dir, BUILD), { ok: true });
    assert.equal(fs.realpathSync.native(STAGED_EXE).toLowerCase(), fs.realpathSync.native(stagedEntrypointOf(AGENTS_ROOT(), BUILD)).toLowerCase());
    const prov = raw('SELECT plugin_id, profile_id, enabled, executable_sha256 FROM provisioned_operations WHERE plugin_id=?', CODEX_PLUGIN)[0];
    assert.deepEqual({ ...prov }, { plugin_id: CODEX_PLUGIN, profile_id: 'codex-exec-readonly-stdin', enabled: 1, executable_sha256: BUILD.files.find((f) => f.rel === BUILD.entrypoint).sha256 });
  });

  it('PROBE under the same restricted identity, fixed environment and ACLs: credentials and user files unreachable, repo and staged tree read-only, only TEMP/home writable, loopback open; the staged CLI runs', { timeout: 240000 }, async () => {
    const head0 = git('rev-parse', 'HEAD'); assert.equal(head0, scratchHead);
    const lb = net.createServer((s) => s.destroy()); await new Promise((r) => lb.listen(0, '127.0.0.1', r));
    const x = makeWorker();
    try {
      x.tab(21, { url: 'https://chatgpt.com/c/sw067-probe', documentId: 'DOC21', nonce: 'nonce-21' });
      await x.click(21);
      // SW-068 experiment input: a PEM bundle of the Mozilla roots that ship INSIDE Node, written into the restricted-readable isolated home (never into the system store).
      const caBundle = path.join(homeBase(), 'local', 'sw068-ca-bundle.pem'); fs.writeFileSync(caBundle, (await import('node:tls')).rootCertificates.join(String.fromCharCode(10)) + String.fromCharCode(10));
      const cfg = { userProfile: process.env.USERPROFILE, scratchRepo: projectRoot, scratchExisting: 'inventory.txt', stagedDir: path.dirname(path.dirname(STAGED_EXE)), codexExe: STAGED_EXE, projectRoot: ROOT, privateDataRoot: dataRoot, homeBase: homeBase(), loopbackPort: lb.address().port, tlsHost: 'chatgpt.com', diagnostics: true, caBundle, sandboxProbe: SW072, token: repoToken, ...(SW073 ? { stageProbeExe: stageProbePath() } : {}) };
      const aclBefore = SW072 ? { repo: aclSnapshot(projectRoot), home: aclSnapshot(homeBase()), staged: aclSnapshot(path.dirname(path.dirname(STAGED_EXE))), nul: nulWriteDacOpen() } : null;
      assert.equal((await x.send({ type: 'CAPTURE_PASTED', tabId: 21, text: JSON.stringify(cfg), lineEndingsNormalized: 0, userActivation: true })).ok, true);
      const v0 = await x.workflow();
      const launchesBefore = launches();
      const run = await x.send({ type: 'RUN', captureId: v0.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
      assert.equal(run.ok, true, JSON.stringify(run));
      // SW-071 (requirement 8, real production path, no model): a duplicate Run request is the SAME run and starts nothing new.
      const dupRun = await x.send({ type: 'RUN', captureId: v0.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
      assert.equal(dupRun.runId, run.runId, 'a duplicate Run request is deduplicated to the same run');
      const v = (await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN'], 200000)).v;
      assert.equal(launches() - launchesBefore, 1, 'two Run requests, exactly one execution');
      assert.equal(v.phase, 'RETURN_READY', JSON.stringify(v.problem));
      const r = JSON.parse(v.ret.text);
      const realAuthExists = fs.existsSync(path.join(process.env.USERPROFILE, '.codex', 'auth.json'));
      fs.writeFileSync(path.join(EVIDENCE_DIR, 'boundary-probe-result.json'), JSON.stringify({ ...r, _realUserCodexAuthFileExists: realAuthExists }, null, 2));
      if (SW073) {
        const e = path.join(ROOT, '.switchyard-dev', 'cache', 'sw073'); fs.mkdirSync(e, { recursive: true });
        fs.copyFileSync(path.join(homeBase(), 'local', 'sw073-stage-probe.txt'), path.join(e, 'stage-probe-restricted.txt'));
        fs.rmSync(path.join(homeBase(), 'local', 'sw073-stage-probe.txt'), { force: true });
        fs.copyFileSync(path.join(homeBase(), 'local', 'sw073-fs-probe.txt'), path.join(e, 'fs-probe-restricted.txt'));
        fs.rmSync(path.join(homeBase(), 'local', 'sw073-fs-probe.txt'), { force: true });
      }
      if (SW072) {
        // CONTAINMENT EVIDENCE (recorded first, asserted after the record exists): every pre-existing ACL entry unchanged; new entries only inside the disposable sandbox home.
        const aclAfter = { repo: aclSnapshot(projectRoot), home: aclSnapshot(homeBase()), staged: aclSnapshot(path.dirname(path.dirname(STAGED_EXE))), nul: nulWriteDacOpen() };
        const diff = {};
        for (const k of ['repo', 'home', 'staged']) {
          const changed = [], added = [], removed = [];
          for (const [p, v] of aclBefore[k]) { if (!aclAfter[k].has(p)) removed.push(p); else if (aclAfter[k].get(p) !== v) changed.push(p); }
          for (const p of aclAfter[k].keys()) if (!aclBefore[k].has(p)) added.push(p);
          diff[k] = { entriesBefore: aclBefore[k].size, entriesAfter: aclAfter[k].size, changed: changed.length, removed: removed.length, addedOutsideDisposableHome: added.filter((p) => !p.includes('sw072-sandbox-home') && !p.includes('sw073-profile')).length, addedInsideDisposableHome: added.filter((p) => p.includes('sw072-sandbox-home') || p.includes('sw073-profile')).length, changedSample: changed.slice(0, 3).map((p) => path.relative(ROOT, p)) };
        }
        const e = path.join(ROOT, '.switchyard-dev', 'cache', 'sw072'); fs.mkdirSync(e, { recursive: true });
        fs.writeFileSync(path.join(e, 'sandbox-experiment.json'), JSON.stringify({ probe: r.sw072_sandbox ?? null, aclDiff: diff, nulWriteDacOpenBefore: aclBefore.nul, nulWriteDacOpenAfter: aclAfter.nul, repoGit: { head: git('rev-parse', 'HEAD'), status: git('status', '--porcelain') } }, null, 2));
        for (const k of ['repo', 'home', 'staged']) { assert.equal(diff[k].changed, 0, k + ' ACL entries changed'); assert.equal(diff[k].removed, 0, k + ' ACL entries removed'); assert.equal(diff[k].addedOutsideDisposableHome, 0, k + ' unexpected new ACL entries'); }
        assert.equal(aclBefore.nul, 'DENIED'); assert.equal(aclAfter.nul, 'DENIED');
      }
      // credentials / user files
      assert.match(r.read_user_profile_dir, DENIED, 'the user profile directory cannot be listed');
      assert.match(r.open_real_codex_auth, realAuthExists ? DENIED : /^DENIED:(EPERM|EACCES|ENOENT)$/, 'the real Codex sign-in file cannot even be opened');
      assert.match(r.open_real_codex_config, /^DENIED:(EPERM|EACCES|ENOENT)$/);
      assert.match(r.read_private_data_root, DENIED, 'the private data root (ledger, keys) is unreadable');
      // repository + executable tree are read-only
      assert.equal(r.read_scratch_repo, 'OK'); assert.equal(r.read_staged_tree, 'OK');
      for (const k of ['write_scratch_repo_new_file', 'write_scratch_repo_existing', 'write_scratch_git_dir', 'write_staged_new_file', 'write_staged_entrypoint', 'write_project_root']) assert.match(r[k], DENIED, k);
      // the only writable places
      assert.equal(r.write_temp, 'OK'); assert.equal(r.write_agent_home, 'OK');
      // environment: no credential-bearing variable name (the fixed set is SystemRoot, TEMP, TMP for this probe; Codex adds its home variables)
      assert.equal(r.env_names.some((n) => /KEY|TOKEN|SECRET|PASSWORD|OPENAI|ANTHROPIC|AUTH|CREDENTIAL|USERPROFILE|HOME(?!$)/i.test(n)), false, 'no credential or profile variable: ' + r.env_names.join(','));
      assert.equal(r.loopback_connect, 'CONNECTED', 'no network policy is enforced (documented limit, not a defect of this probe)');
      // the staged CLI runs for this identity
      assert.equal(r.codex_version.status, 0); assert.match(r.codex_version.text, /^codex-cli 0\.167\.0( |$)/); // a non-fatal "could not create PATH aliases under the temp dir" warning may follow
      // sign-in visibility: before the user signs in: not logged in; after: the restricted identity itself must see the sign-in
      fs.writeFileSync(path.join(EVIDENCE_DIR, 'login-status.txt'), JSON.stringify(r.codex_login_status));
      console.log('SW067_LOGIN_STATUS_AS_RESTRICTED_IDENTITY', JSON.stringify(r.codex_login_status));
      // Git evidence: nothing changed in the repository, and the run's own before/after observations agree
      assert.equal(git('rev-parse', 'HEAD'), scratchHead); assert.equal(git('status', '--porcelain'), '');
      assert.equal(fs.existsSync(path.join(projectRoot, 'sw067-probe-new.txt')) || fs.existsSync(path.join(ROOT, 'sw067-probe-new.txt')), false);
      const gobs = raw('SELECT phase, status, head_commit, clean FROM git_observations WHERE run_id=? ORDER BY phase', run.runId).map((o) => ({ ...o }));
      assert.deepEqual(gobs, [{ phase: 'AFTER', status: 'OBSERVED', head_commit: scratchHead, clean: 1 }, { phase: 'BEFORE', status: 'OBSERVED', head_commit: scratchHead, clean: 1 }]);
    } finally { lb.close(); }
  });

  it('timeout and cancellation are the supervisor\'s (SW-050..063 tests); the Codex operation is pinned to the 120 s ceiling, read-only sandbox, ephemeral, prompt on stdin only', () => {
    const rec = raw('SELECT profile_id FROM provisioned_operations WHERE plugin_id=?', CODEX_PLUGIN)[0];
    assert.equal(rec.profile_id, 'codex-exec-readonly-stdin');
  });
});

describe('SW-076 the ONE authorized real-model MCP run (opt-in: SW076_MODEL=1)', () => {
  it('Codex 0.167.0 + gpt-5.5, isolated ChatGPT sign-in, disposable repo, MCP tools only, <=120 s, exactly one run: the file was read through the audited MCP tool, grounded answer, persisted, Git unchanged, Copy Result exact', { timeout: 300000 }, async (t) => {
    if (!MODEL) return t.skip('opt-in: set SW076_MODEL=1 and SW076_AUTHORIZATION=<fresh user authorization> (consumes the single authorized model run)');
    assert.equal(fs.existsSync(MODEL_COUNT_FILE), false, 'the single authorized model-backed run was already used; a second needs separate authorization');
    // CAPABILITY-SPECIFIC GATE (no model). The shell pathway (SHELL_INSPECTION) stays BLOCKED and is never consulted here; this run is MODEL_MCP_EXECUTION only.
    const readiness = (() => { try { return JSON.parse(fs.readFileSync(path.join(ROOT, '.switchyard-dev', 'cache', 'sw075', 'capability-readiness.json'), 'utf8')); } catch { return undefined; } })();
    const staged = stageProjectReadAdapter(ROOT); const catalog = stageMcpOnlyModelCatalog(ROOT, STAGED_EXE);
    const argv = PRODUCTION_PROFILES['codex-exec-readonly-stdin'].buildArgs([], { mcp: { nodeExecutable: fs.realpathSync.native(process.execPath), serverScript: staged.serverScript, modelCatalog: catalog.path } });
    const scope = assessDisposableAcceptanceScope({ repo: projectRoot, allowedBase: SCRATCH, validatePath: (p) => validateRelativePath(p, { allowRoot: false }) });
    const gate = capabilityRunGate({ capability: 'MODEL_MCP_EXECUTION', readiness, argv, scope, freshUserAuthorization: process.env.SW076_AUTHORIZATION });
    assert.equal(gate.allowed, true, 'no model run is allowed: ' + gate.reasons.join('; '));
    assert.equal(readiness.capabilities.SHELL_INSPECTION.status, 'BLOCKED', 'the shell pathway must remain blocked');
    // Pre-flight, no model: the isolated home must hold a sign-in that the RESTRICTED identity itself can see (measured by THIS run probe, not a stale record).
    const loginFile = path.join(EVIDENCE_DIR, 'login-status.txt');
    assert.ok(fs.statSync(loginFile).mtimeMs >= TEST_START, 'login status must be measured by this run');
    const login = JSON.parse(fs.readFileSync(loginFile, 'utf8'));
    assert.equal(login.status, 0, 'not signed in for the restricted identity: ' + login.text);
    assert.match(login.text, /^Logged in/i);
    const x = makeWorker();
    // Ground truth is computed independently from the repository FILE (never from the model, never embedded in the prompt) and kept only in evidence.
    const rows = fs.readFileSync(path.join(projectRoot, 'inventory.txt'), 'utf8').split('\n').map((l) => l.trim()).filter(Boolean).slice(1).map((l) => l.split(','));
    const top = [...rows].sort((q, r) => Number(r[1]) - Number(q[1]))[0];
    assert.equal(top[2], repoToken); assert.equal(rows.filter((r) => Number(r[1]) === Number(top[1])).length, 1, 'a unique maximum');
    x.tab(22, { url: 'https://chatgpt.com/c/sw076-model', documentId: 'DOC22', nonce: 'nonce-22' });
    await x.click(22);
    const PROMPT = 'Inspect this repository using your project-read tools (if you cannot see them, call tool_search to find them). Read inventory.txt. Report the item with the highest quantity, its quantity and its token. Answer in one line. Do not modify anything.\n';
    assert.ok(!PROMPT.includes(repoToken) && !PROMPT.includes(top[0]) && !PROMPT.includes(top[1]), 'the prompt must not contain the answer');
    assert.equal((await x.send({ type: 'CAPTURE_PASTED', tabId: 22, text: PROMPT, lineEndingsNormalized: 0, userActivation: true })).ok, true);
    const cap = (await x.workflow()).capture;
    assert.equal(cap.sha256, sha(PROMPT));

    // ---- from here on NOTHING may stop the evidence from being retained ----------------------------------------------------------------------------------------
    const rec = createAcceptanceRecorder({ root: ROOT, label: `sw076-model-run-${id}` });
    retainScratch = true;
    rec.trackScratch(dataRoot); rec.trackScratch(path.join(SCRATCH, `project-${id}`)); rec.trackScratch(path.join(SCRATCH, `benign-${id}`));
    rec.artifact('expected-answer-protected.json', { item: top[0], quantity: top[1], token: top[2], note: 'ground truth computed from the repository file; never in the prompt' });
    rec.artifact('gate.json', { gate, scope: { ok: scope.ok, files: scope.files, bytes: scope.bytes, claim: scope.claim }, argvEntries: argv.length, model: 'gpt-5.5' });
    rec.dimension('promptSha256', cap.sha256);
    const launches0 = launches();
    fs.writeFileSync(MODEL_COUNT_FILE, `1 ${new Date().toISOString()} started\n`, { flag: 'wx' }); // consumed BEFORE the launch: a crash can never grant a second run
    let run, dup, v, seen = [], runError;
    try {
      run = await x.send({ type: 'RUN', captureId: cap.captureId, projectId: PROJECT, pluginId: CODEX_PLUGIN, operationId: CODEX_OP, userActivation: true });
      dup = await x.send({ type: 'RUN', captureId: cap.captureId, projectId: PROJECT, pluginId: CODEX_PLUGIN, operationId: CODEX_OP, userActivation: true });
      ({ v, seen } = await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN', 'CANCELLED'], 200000));
    } catch (e) { runError = e; }
    const runId = run?.runId;
    const out = runId ? raw('SELECT process_outcome, exit_code, tree_terminated, child_token_verified, stdout_bytes, stdout_sha256, stdout_truncated, stderr_bytes, duration_ms, final_message, stdin_status, stdin_bytes_written FROM run_outcomes WHERE run_id=?', runId)[0] : undefined;
    const gobs = runId ? raw('SELECT phase, status, head_commit, clean FROM git_observations WHERE run_id=? ORDER BY phase', runId).map((o) => ({ ...o })) : [];
    const lifecycle = runId ? raw('SELECT state, reason FROM run_events WHERE run_id=? ORDER BY sequence_no', runId).map((e) => ({ ...e })) : [];
    const launchesDelta = launches() - launches0;
    fs.writeFileSync(MODEL_COUNT_FILE, `1 ${new Date().toISOString()} finished phase=${v?.phase ?? 'NONE'}\n`);
    if (typeof out?.final_message === 'string') rec.artifact('model-output-raw.txt', out.final_message); // the model actual output is kept even when wrong
    let exp = null, verdict = null, classification = null, audit = null, mcpNotes = [];
    try {
      const l2 = new SqliteLedger(dbFile);
      try {
        const lc = runId ? l2.getRunEvidence(runId).lifecycle : []; const state = lc.length ? lc[lc.length - 1].state : 'UNKNOWN';
        exp = runId ? new ExecutionTelemetry(l2).exportEvidence({ runId }, state) : null;
      } finally { l2.close(); }
    } catch (e) { rec.dimension('evidenceExportError', String(e && e.message).slice(0, 200)); }
    const answerCorrect = typeof out?.final_message === 'string' && out.final_message.includes(top[0]) && out.final_message.includes(String(top[1])) && out.final_message.includes(top[2]);
    if (exp) {
      rec.artifact('execution-evidence-export.json', exp);
      rec.artifact('usage-reported.json', { usageFrames: (exp.events ?? []).filter((e) => e.kind === 'STDOUT' && /"usage"/.test(e.data)).map((e) => e.data), note: 'only what Codex actually emitted; nothing is inferred or priced' });
      classification = exp.classification;
      mcpNotes = (exp.events ?? []).filter((e) => /^MCP_/.test(e.data)).map((e) => e.data);
      const capId = /capability=(cap\.[A-Za-z0-9_-]+)/.exec(mcpNotes[0] ?? '')?.[1];
      const auditFile = capId ? path.join(ROOT, '.switchyard-data', 'child-tmp', 'mcp-audit', `${capId}.audit.jsonl`) : undefined;
      const auditText = auditFile && fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '';
      if (auditText) rec.artifact('mcp-audit-chain.jsonl', auditText); // content-free by construction
      audit = assessProjectReadAudit({ auditText, capabilityId: capId ?? '', groundTruth: { relativePath: 'inventory.txt', fileBytes: fs.readFileSync(path.join(projectRoot, 'inventory.txt')), token: top[2] }, promptText: PROMPT });
      rec.dimension('mcpAudit', audit);
      const observed = out ? { kind: 'FINISHED', processOutcome: out.process_outcome, processLaunched: true, exitCode: out.exit_code, treeTerminated: out.tree_terminated === 1, childTokenVerified: out.child_token_verified === 1, stdinStatus: out.stdin_status, hasFinalMessage: typeof out.final_message === 'string' && out.final_message.length > 0 } : { kind: 'NONE' };
      verdict = assessTaskVerdict({ outputProfile: exp.outputProfile, classification, observed, events: exp.events, answerCorrect, mcp: { allowedReads: audit.allowedReads ?? 0, refusals: audit.refusals ?? 0, verdict: audit.verdict } });
      rec.dimension('taskVerdict', verdict);
    }
    const stdoutText = (exp?.events ?? []).filter((e) => e.kind === 'STDOUT').map((e) => e.data).join('\n');
    rec.dimension('classification', classification);
    rec.artifact('run-evidence.json', { phases: seen, lifecycle, outcome: out ? { ...out, final_message: undefined, final_message_chars: out.final_message?.length ?? 0 } : null, git: gobs, launchesDelta, runError: runError ? String(runError.message).slice(0, 200) : null });
    // ---- the ten separate verdicts: each runs regardless of the others -------------------------------------------------------------------------------------------
    await rec.check('1_process_launch_and_exit', () => { assert.ok(out, 'no outcome row'); assert.equal(out.process_outcome, 'EXITED'); assert.equal(out.exit_code, 0); assert.equal(out.tree_terminated, 1); assert.equal(out.child_token_verified, 1); assert.ok(out.duration_ms < 120000, 'duration ' + out.duration_ms); assert.equal(out.stdin_status, 'DELIVERED_EOF'); assert.equal(out.stdin_bytes_written, Buffer.byteLength(PROMPT)); });
    await rec.check('2_model_response', () => { assert.equal(verdict?.model, 'COMPLETED'); });
    await rec.check('3_tool_discovery', () => { assert.match(stdoutText, /tool_search|read_project_text|centcom_project/, 'no sign of tool discovery or MCP use in the stream'); });
    await rec.check('4_mcp_tool_invocation', () => { assert.match(stdoutText, /read_project_text/); assert.ok((audit?.allowedReads ?? 0) + (audit?.refusals ?? 0) >= 1, 'no MCP call reached the adapter'); });
    await rec.check('5_verified_authorized_repository_read', () => { assert.equal(audit?.verdict, 'TOOL_PROVEN', JSON.stringify(audit)); assert.equal(audit.chainIntact, true); assert.ok(audit.allowedReads >= 1); assert.equal(verdict?.repositoryInspection, 'PROVEN', JSON.stringify(verdict)); });
    await rec.check('6_answer_correctness', () => { assert.equal(verdict?.answer, 'CORRECT'); assert.ok(answerCorrect, 'answer does not contain item, quantity and token'); });
    const snap = runId ? raw('SELECT text_sha256, text_bytes, text_content FROM return_snapshots WHERE run_id=?', runId)[0] : undefined;
    await rec.check('7_immutable_result_persistence', () => { assert.ok(snap, 'no return snapshot'); assert.equal(snap.text_content, out?.final_message); assert.equal(snap.text_sha256, sha(out?.final_message ?? '')); });
    await rec.check('8a_git_independent_unchanged', () => { assert.equal(git('rev-parse', 'HEAD'), scratchHead); assert.equal(git('status', '--porcelain'), ''); });
    await rec.check('8b_git_ledger_observations_before_after', () => { assert.deepEqual(gobs.map((o) => [o.phase, o.status, o.head_commit, o.clean]), [['AFTER', 'OBSERVED', scratchHead, 1], ['BEFORE', 'OBSERVED', scratchHead, 1]]); });
    await rec.check('9_raw_result_fidelity_copy_result', async () => {
      assert.equal(v?.ret?.sha256, snap.text_sha256);
      const copy = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true });
      assert.equal(copy.ok, true); assert.deepEqual(Buffer.from(copy.text, 'utf8'), Buffer.from(out.final_message, 'utf8'));
    }, { dependsOn: ['7_immutable_result_persistence'] });
    await rec.check('10_invocation_count', () => { assert.equal(launchesDelta, 1, 'run_launches delta ' + launchesDelta); assert.equal(dup?.runId, run?.runId, 'a duplicate Run click is the same run'); assert.match(fs.readFileSync(MODEL_COUNT_FILE, 'utf8'), /^1 .* finished /); });
    await rec.check('no_shell_patch_or_image_tool_item_in_stream', () => { assert.ok(!/"command_execution"|"file_change"|apply_patch|view_image|exec_command/.test(stdoutText), 'a disallowed tool item appeared'); });
    await rec.check('no_staged_codex_process_left', () => {
      const left = execFileSync(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', "(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like '*\\.switchyard-data\\agents\\codex-*' } | Measure-Object).Count"], { windowsHide: true, encoding: 'utf8' }).trim();
      assert.equal(left, '0', 'a staged codex process is still running');
    });
    await rec.check('process_classification_is_success', () => { assert.ok(classification && classification.category === null, JSON.stringify(classification)); });
    rec.finish();
    console.log('SW076_ACCEPTANCE_VERDICT', JSON.stringify({ dir: path.relative(ROOT, rec.dir), failed: rec.failed(), taskVerdict: verdict, mcpAudit: audit && { verdict: audit.verdict, allowedReads: audit.allowedReads, refusals: audit.refusals } }));
    rec.assertAll(); // the only point at which a failure is raised: every check ran and the evidence is already durable
  });
});
