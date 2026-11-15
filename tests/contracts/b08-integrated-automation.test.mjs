import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import http from 'node:http';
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

/**
 * SW-062 INTEGRATED ACCEPTANCE (automated part). Everything that can run without a physical gesture, the native side panel or chatgpt.com:
 *
 *   REAL: the compiled native bootstrap host as its own OS process (Chrome's framing and command line), the daemon as a DETACHED OS process started by that
 *         host from the pinned files, SQLite, DPAPI, AES-GCM capture sealing, the restricted Job supervisor running the benign reference operation, and the
 *         REAL secure worker source (bundled) driven through its message boundary.
 *   EMULATED (declared boundary): the `chrome` API object. sendNativeMessage spawns the real host exactly as Chrome does; fetch adds the exact extension
 *         Origin as Chromium does; tabs/scripting return what a page with the given URL, document id, nonce and selection would return. The DOM insertion
 *         itself is covered in Chromium by tests/vertical/b08-workflow.probe.mjs and sw061-prosemirror-composer.test.mjs.
 *   NOT RUN here: physical toolbar gesture, native side panel, live chatgpt.com, real model CLI.
 */

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const ext = path.join(ROOT, 'apps', 'extension');
const PARENT = path.join(ROOT, '.switchyard-data', 'sw062b');
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw062b', 'b08');
const EXT_ID = 'k'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const PANEL = `${ORIGIN}/sidepanel/index.html`;
const SENDER = Object.freeze({ id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 0 });
const PLUGIN = 'plugin.b08';
const PLUGIN_RISK = 'plugin.b08risk';
const OP = 'op.echo';
const PROJECT = 'project.b08';
const SRC = 'https://chatgpt.com/c/b08-conversation';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const id = crypto.randomBytes(4).toString('hex');

let dataRoot, paths, dbFile, secret, installation, projectRoot;
let preserveFailure = false;
const hostCalls = [];

async function openLedger() {
  for (let i = 0; ; i += 1) { try { return new SqliteLedger(dbFile); } catch (e) { if (i >= 20) throw e; await sleep(250); } }
}
const raw = (sql, ...a) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...a).map((r) => ({ ...r })); } finally { db.close(); } };
const launches = () => raw('SELECT COUNT(*) n FROM run_launches')[0].n;
const runs = () => raw('SELECT COUNT(*) n FROM run_intents')[0].n;
const runtime = () => { try { return JSON.parse(fs.readFileSync(path.join(dataRoot, 'run', 'daemon.json'), 'utf8')); } catch { return undefined; } };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
async function killDaemon(r = runtime()) {
  if (r && alive(r.pid)) process.kill(r.pid);
  await sleep(700); // Windows releases the dead process's file handles (WAL/SHM) shortly after it is reported gone
  // Observe exit after the handle-release grace as well. A fixed sleep alone
  // is not an exit oracle under a loaded Windows regression run.
  for (let i = 0; r && i < 100 && alive(r.pid); i += 1) await sleep(100);
  if (r) assert.equal(alive(r.pid), false, 'the captured fixture daemon must be gone before its runtime files are removed');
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
  const st = { listener: undefined, clicked: undefined, tabs: new Map(), injections: [], lastError: undefined, panelsOpened: 0, requests: [], offline: false };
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
  const browserFetch = async (url, init = {}) => {
    const { cache: _c, credentials: _cr, ...rest } = init;
    const body=JSON.parse(init.body??'{}'), record={path:new URL(url).pathname,port:Number(new URL(url).port),watch:body.watchOnly===true,started:Date.now(),requestBytes:Buffer.byteLength(init.body??'')}; st.requests.push(record);
    if(st.offline)throw new TypeError('network unavailable');
    if(st.gate)await st.gate;
    if(st.activityUnavailable && record.path.endsWith('/activity'))return new Response('{}',{status:503});
    try {
      const response=await fetch(url,{...rest,headers:{...(init.headers??{}),origin:ORIGIN}});
      record.status=response.status;record.elapsedMs=Date.now()-record.started;record.responseBytes=Buffer.byteLength(await response.clone().text());
      if(st.loseRunResponse && /^\/v1\/captures\/[^/]+\/run$/.test(record.path)){
        st.loseRunResponse=false;
        throw new DOMException('Test boundary: committed run response lost', 'TimeoutError');
      }
      return response;
    } catch(error) { record.elapsedMs=Date.now()-record.started;record.error=error.name;record.cause=error.cause?.code;throw error; }
  };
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
  const d = await startSecureDaemon({ projectRoot: ROOT, dataRoot, approvedProject: { projectId: PROJECT, root: projectRoot }, devSmokeProfiles: true, port: 0 });
  try {
    for (const p of [PLUGIN, PLUGIN_RISK]) await d.provisionedActions.provisionOperation({ pluginId: p, operationId: OP, profileId: 'reference-script-stdin', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script });
    installation = d.authority.createInstallation(ORIGIN);
    secret = installation.secret;
    const exp = new Date(Date.now() + 3600e3);
    d.authority.grantOperation(installation.principalId, PROJECT, PLUGIN, OP, 'read', exp, true, 'RUN_CLICK');
    d.authority.grantOperation(installation.principalId, PROJECT, PLUGIN_RISK, OP, 'read', exp, true); // LOCAL_CONFIRM: needs the separate local confirmation
    assert.throws(() => d.authority.grantOperation(installation.principalId, PROJECT, PLUGIN, OP, 'write_project', exp, true, 'RUN_CLICK'), /RUN_CLICK_REQUIRES_VERIFIED_READ/, 'a run-click grant can never be broader than verified read');
  } finally { await d.close(); }
  writeConfig();
});

after(async () => {
  await killDaemon();
  await sleep(800);
  if (preserveFailure) { console.log('RETAINED_B08_FAILURE '+dataRoot); return; }
  for (const d of [dataRoot, path.join(SCRATCH, `project-${id}`), path.join(SCRATCH, `benign-${id}`)]) { try { fs.rmSync(d, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 }); } catch { /* reported by the next run */ } }
});

describe('SW-062 (l) native messaging protocol: the real host process', () => {
  const ping = (o = {}) => callNativeHost(paths.nativeHostEntry, o.config ?? paths.hostConfig, o.origin ?? ORIGIN, o.msg ?? { v: 1, type: 'PING' });
  it('answers PING for exactly the pinned extension origin and refuses every other one', async () => {
    assert.deepEqual(await ping(), { v: 1, ok: true, type: 'PONG', installed: true, hostVersion: HOST_VERSION });
    assert.deepEqual(await ping({ origin: `chrome-extension://${'b'.repeat(32)}` }), { v: 1, ok: false, code: 'HOST_ORIGIN_MISMATCH' });
  });
  it('refuses malformed, unknown, extra-field and oversized messages with a fixed code (nothing is started)', async () => {
    for (const msg of [{ v: 1, type: 'EXEC', cmd: 'calc.exe' }, { v: 2, type: 'PING' }, { v: 1, type: 'CONNECT', port: 1 }, 'hello', [1]]) {
      assert.deepEqual(await ping({ msg }), { v: 1, ok: false, code: 'HOST_MESSAGE_INVALID' }, JSON.stringify(msg));
    }
    assert.deepEqual(await ping({ msg: { v: 1, type: 'PING', pad: 'x'.repeat(5000) } }), { v: 1, ok: false, code: 'HOST_MESSAGE_TOO_LARGE' });
    assert.equal(runtime(), undefined, 'no daemon was started by a refused message');
  });
  it('a missing or tampered host configuration is refused before any start; a rebuilt daemon needs one re-consent', async () => {
    assert.deepEqual(await ping({ config: path.join(dataRoot, 'install', 'absent.json') }), { v: 1, ok: false, code: 'HOST_NOT_INSTALLED' });
    const good = fs.readFileSync(paths.hostConfig, 'utf8');
    try {
      const c = JSON.parse(good); c.nodeExe = 'C:\\Windows\\System32\\calc.exe'; fs.writeFileSync(paths.hostConfig, JSON.stringify(c));
      assert.deepEqual(await callNativeHost(paths.nativeHostEntry, paths.hostConfig, ORIGIN, { v: 1, type: 'CONNECT' }), { v: 1, ok: false, code: 'HOST_CONFIG_TAMPERED' });
      writeConfig({ daemonTreeSha256: 'f'.repeat(64) }); // validly MACed, but the code on disk is not the code the user approved
      assert.deepEqual(await callNativeHost(paths.nativeHostEntry, paths.hostConfig, ORIGIN, { v: 1, type: 'CONNECT' }), { v: 1, ok: false, code: 'UPDATE_REQUIRES_RECONSENT' });
      writeConfig({ nodeSha256: '0'.repeat(64) });
      assert.deepEqual(await callNativeHost(paths.nativeHostEntry, paths.hostConfig, ORIGIN, { v: 1, type: 'CONNECT' }), { v: 1, ok: false, code: 'INSTALL_INTEGRITY_FAILED' });
      assert.equal(runtime(), undefined, 'nothing was started');
    } finally { fs.writeFileSync(paths.hostConfig, good); }
  });
  it('a stale runtime record that points at a foreign local server (busy/reused port) is never trusted: a fresh pinned daemon is started', async () => {
    const foreign = http.createServer((q, s) => { s.writeHead(200, { 'content-type': 'text/html' }); s.end('<html>not a daemon</html>'); });
    await new Promise((r) => foreign.listen(0, '127.0.0.1', r));
    try {
      fs.mkdirSync(path.join(dataRoot, 'run'), { recursive: true });
      fs.writeFileSync(path.join(dataRoot, 'run', 'daemon.json'), JSON.stringify({ schemaVersion: 1, port: foreign.address().port, pid: process.pid, instanceId: 'x' }));
      const r = await callNativeHost(paths.nativeHostEntry, paths.hostConfig, ORIGIN, { v: 1, type: 'CONNECT' });
      assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.daemonStarted, true); assert.notEqual(r.port, foreign.address().port);
      assert.match(r.bearerToken, /^[A-Za-z0-9_-]{16,}$/);
    } finally { foreign.close(); await killDaemon(); }
  });
  it('SW-063: a start lock left by a KILLED host (dead owner pid) is taken over at once instead of blocking the next connect', async () => {
    fs.mkdirSync(path.join(dataRoot, 'run'), { recursive: true });
    const dead = spawn(process.execPath, ['-e', '0'], { windowsHide: true, stdio: 'ignore' }); await new Promise((r) => dead.on('exit', r));
    fs.writeFileSync(path.join(dataRoot, 'run', 'start.lock'), String(dead.pid));
    try {
      // SW-077: the property is "a dead owner releases the lock at once", NOT "a cold daemon starts within N seconds". The old assertion bounded the WHOLE connect (host start + integrity hashing +
      // daemon cold start) by 20 s and failed under full-suite load although the takeover itself was immediate. The takeover is observed directly: the lock file's owner changes from the dead pid to a
      // live one. The pre-fix behaviour waited for the lock timeout (30 s, startTimeoutMs), so a takeover observed well inside half of that, measured from the host spawn, is the discriminating fact.
      const t0 = Date.now(); let takeoverMs = -1;
      const watch = (async () => { while (takeoverMs < 0 && Date.now() - t0 < 60000) { try { const o = Number(fs.readFileSync(path.join(dataRoot, 'run', 'start.lock'), 'utf8').trim()); if (Number.isInteger(o) && o > 0 && o !== dead.pid) takeoverMs = Date.now() - t0; } catch { /* released or not yet rewritten */ } await sleep(25); } })();
      const r = await callNativeHost(paths.nativeHostEntry, paths.hostConfig, ORIGIN, { v: 1, type: 'CONNECT' });
      await watch;
      assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.daemonStarted, true);
      assert.ok(takeoverMs >= 0 && takeoverMs < 15000, 'the dead owner lock was not taken over promptly (observed takeover ' + takeoverMs + ' ms; the lock timeout is 30000 ms)');
      assert.equal(fs.existsSync(path.join(dataRoot, 'run', 'start.lock')), false, 'released');
    } finally { await killDaemon(); }
  });
  it('SW-063: the daemon a host starts inherits NO handle of the host (the pipes close with the host; the daemon keeps running independently)', async () => {
    const child = spawn(process.execPath, [paths.nativeHostEntry, '--config', paths.hostConfig, `${ORIGIN}/`, '--parent-window=0'], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    const closed = new Promise((r) => child.on('close', r));
    let out = Buffer.alloc(0); child.stdout.on('data', (d) => { out = Buffer.concat([out, d]); });
    const body = Buffer.from(JSON.stringify({ v: 1, type: 'CONNECT' })); const h = Buffer.alloc(4); h.writeUInt32LE(body.length, 0);
    child.stdin.end(Buffer.concat([h, body]));
    try {
      const state = await Promise.race([closed.then(() => 'CLOSED'), sleep(25000).then(() => 'PIPES_HELD_OPEN')]);
      assert.equal(state, 'CLOSED', 'a daemon that inherited the host pipes would keep stdout/stderr open after the host exited');
      const reply = JSON.parse(out.subarray(4, 4 + out.readUInt32LE(0)).toString('utf8'));
      assert.equal(reply.ok, true, JSON.stringify(reply)); assert.equal(reply.daemonStarted, true);
      const rt = runtime(); assert.ok(rt && alive(rt.pid), 'the daemon outlives the host that started it');
      await sleep(1500); assert.ok(alive(rt.pid), 'and keeps living');
    } finally { await killDaemon(); }
  });
});

describe('SW-062 integrated workflow through the real host, a detached daemon and the real worker', () => {
  const SELECTION = '  Summarise README.txt in one line.\nKeep `code` and\ttabs exact.  ';
  const EXPECTED = SELECTION + '\n'; // the benign reference operation echoes stdin plus one LF
  let w, runId, returnId;

  it('(a, l) without the native host the panel gets ONE actionable repair state, not NO_CAPTURE or raw ids', async () => {
    const missing = makeWorker({ nativeError: 'Specified native messaging host not found.' });
    let v = await missing.workflow();
    assert.equal(v.phase, 'REPAIR'); assert.equal(v.problem.code, 'NATIVE_HOST_MISSING'); assert.match(v.problem.action, /setup/);
    const forbidden = makeWorker({ nativeError: 'Access to the specified native messaging host is forbidden.' });
    v = await forbidden.workflow();
    assert.equal(v.problem.code, 'NATIVE_HOST_FORBIDDEN');
    const foreign = makeWorker({ callerOrigin: `chrome-extension://${'c'.repeat(32)}` });
    v = await foreign.workflow();
    assert.equal(v.problem.code, 'HOST_ORIGIN_MISMATCH');
  });

  it('(a) toolbar click = capture + panel open; the host starts the daemon; preview is the exact selection; ZERO pairing steps', { timeout: 120000 }, async () => {
    w = makeWorker();
    w.tab(7, { selection: SELECTION });
    const before = hostCalls.length;
    await w.click(7);
    const v = await w.workflow();
    assert.equal(w.st.panelsOpened, 1, 'sidePanel.open was called from the gesture');
    assert.equal(v.phase, 'CAPTURED', JSON.stringify(v.problem));
    assert.equal(v.connection, 'CONNECTED');
    assert.equal(v.capture.text, SELECTION); assert.equal(v.capture.sha256, sha(SELECTION)); assert.equal(v.capture.source, SRC);
    assert.deepEqual(v.operations.map((o) => `${o.pluginId}:${o.consent}`).sort(), [`${PLUGIN}:RUN_CLICK`, `${PLUGIN_RISK}:LOCAL_CONFIRM`]);
    assert.ok(hostCalls.slice(before).every((c) => c.type === 'CONNECT' && c.name === 'com.my_centcom.bridge'));
    assert.ok(runtime()?.pid > 0 && alive(runtime().pid), 'a detached daemon process is running');
    assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, 1);
    assert.equal(fs.readFileSync(dbFile).includes(Buffer.from('Summarise README')), false, 'the capture is encrypted at rest');
  });

  it('SW-097-R1 authenticated idle with no run/history stays CONNECTED; concurrent panels share one bounded conditional wait', async()=>{
    const v=await w.workflow();assert.equal(v.daemonHealth.state,'CONNECTED');assert.equal(v.run,null);
    const diag=await w.send({type:'GET_DIAGNOSTICS'});assert.match(diag.text,/connection=CONNECTED/);
    const start=w.st.requests.length, launchesBefore=launches();
    const [a,b]=await Promise.all([w.workflow(1800,v.version),w.workflow(1800,v.version)]);
    const requests=w.st.requests.slice(start);assert.equal(requests.length,1,JSON.stringify(requests));
    assert.equal(requests[0].watch,true);assert.ok(requests[0].elapsedMs>=1300);assert.ok(requests[0].responseBytes<400);
    assert.equal(a.version,v.version);assert.equal(b.version,v.version);assert.equal(a.daemonHealth.state,'CONNECTED');assert.equal(launches(),launchesBefore);
  });

  it('SW-097 exact preview approval preserves code bytes; mismatches, size, stale binding and edits fail closed', async () => {
    const v=await w.workflow(), captureId=v.capture.captureId;
    const original=v.capture.text;
    const request=text=>({type:'SET_TASK',captureId,text,sha256:sha(text),userActivation:true});
    assert.equal((await w.send({...request(original),sha256:'0'.repeat(64)})).code,'READBACK_MISMATCH');
    assert.equal((await w.send({...request(original),userActivation:false})).code,'NO_USER_ACTION');
    assert.equal((await w.send(request('x'.repeat(32769)))).ok,false);
    const code='  const path = "C:\\code\\file";\n\t```js\n  const rocket = "\u{1f680}";\n```\n\n';
    const changed=await w.send(request(code));assert.equal(changed.ok,true,JSON.stringify(changed));
    assert.equal(changed.view.text,code);assert.equal(changed.view.sha256,sha(code));assert.equal(changed.view.fidelity,'EDITED_TASK_TEXT');
    w.st.tabs.get(7).nonce='changed';
    assert.equal((await w.send({...request(code+'a'),captureId:changed.view.captureId})).code,'DOCUMENT_CHANGED');
    w.st.tabs.get(7).nonce='nonce-7-a';
    const back=await w.send({...request(original),captureId:changed.view.captureId});assert.equal(back.ok,true,JSON.stringify(back));
    assert.equal(back.view.text,original);assert.equal(runs(),0);assert.equal(launches(),0);
  });

  it('(e, j) Run is one click: duplicate clicks create ONE run and ONE launch; status and the result preview arrive by push', { timeout: 150000 }, async () => {
    const v0 = await w.workflow();
    const runMsg = { type: 'RUN', captureId: v0.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true };
    assert.equal((await w.send({ ...runMsg, userActivation: false })).code, 'NO_USER_ACTION');
    const [a, b] = await Promise.all([w.send(runMsg), w.send(runMsg)]);
    const ok = [a, b].filter((r) => r.ok);
    assert.ok(ok.length >= 1 && [a, b].every((r) => r.ok || r.code === 'BUSY'), JSON.stringify([a, b]));
    const again = await w.send(runMsg);
    assert.equal(again.ok, true); assert.equal(again.duplicate, true); assert.equal(again.runId, ok[0].runId);
    runId = ok[0].runId;
    assert.equal(ok[0].consent, 'RUN_CLICK');
    const { v, seen } = await w.until(['RETURN_READY', 'FAILED', 'UNKNOWN']);
    assert.equal(v.phase, 'RETURN_READY', seen.join('>'));
    assert.equal(v.ret.text, EXPECTED); assert.equal(v.ret.sha256, sha(EXPECTED));
    assert.equal(v.daemonHealth.state,'CONNECTED');
    const diag=await w.send({type:'GET_DIAGNOSTICS'});assert.match(diag.text,/processStatus=Completed - exit code 0/);assert.match(diag.text,/processEvidence=OBSERVED/);
    returnId = v.ret.returnId;
    assert.equal(runs(), 1); assert.equal(launches(), 1, 'exactly one process launch for three clicks');
    assert.deepEqual(raw("SELECT reason FROM run_events WHERE run_id=? AND state='QUEUED'", runId), [{ reason: 'USER_RUN_CLICK' }]);
  });

  it('SW-097-R1 disconnect retains STALE process facts; bounded recovery restores authenticated health and cursor without relaunch', {timeout:90000}, async()=>{
    const before=await w.workflow(),cursor=before.activity.cursor,launchCount=launches();
    w.st.activityUnavailable=true;const staleHistory=await w.workflow();assert.equal(staleHistory.daemonHealth.state,'CONNECTED');assert.equal(staleHistory.daemonHealth.activityFreshness,'STALE');
    assert.match((await w.send({type:'GET_DIAGNOSTICS'})).text,/connection=CONNECTED.*activityFreshness=STALE/);w.st.activityUnavailable=false;
    const historyRecovered=await w.workflow(1800,staleHistory.version);assert.equal(historyRecovered.daemonHealth.activityFreshness,'OBSERVED');
    w.st.offline=true;
    const offline=await w.workflow();assert.equal(offline.daemonHealth.state,'DISCONNECTED');assert.equal(offline.daemonHealth.activityFreshness,'STALE');
    const diag=await w.send({type:'GET_DIAGNOSTICS'});assert.match(diag.text,/connection=DISCONNECTED/);assert.match(diag.text,/processStatus=Completed - exit code 0/);assert.match(diag.text,/processEvidence=STALE/);
    const start=Date.now(),count=w.st.requests.length;
    await w.workflow(500,offline.version);assert.ok(Date.now()-start>=450);assert.equal(w.st.requests.length,count,'no retry before recovery deadline');
    w.st.offline=false;let release;w.st.gate=new Promise(r=>{release=r;});const recovering=w.workflow();
    await sleep(50);const reconnectDiag=await w.send({type:'GET_DIAGNOSTICS'});assert.match(reconnectDiag.text,/connection=RECONNECTING/);release();w.st.gate=undefined;
    const recovered=await recovering;assert.equal(recovered.daemonHealth.state,'CONNECTED');assert.equal(recovered.activity.cursor,cursor);assert.equal(launches(),launchCount);
    const n=w.st.requests.length;await w.workflow(1000,recovered.version);
    assert.equal(w.st.requests.slice(n).filter(r=>!r.watch).length,0,'historical events do not force repeated full reads');
  });

  it('(b, c) worker stop / extension reload: a NEW worker resumes the finished result silently (0 re-pairings, no re-run)', { timeout: 60000 }, async () => {
    const fresh = makeWorker(); // nothing survives in memory: this is what a terminated worker or a reloaded extension looks like
    fresh.tab(7, { selection: SELECTION });
    const v = await fresh.workflow();
    assert.equal(v.phase, 'RETURN_READY'); assert.equal(v.ret.returnId, returnId); assert.equal(v.ret.text, EXPECTED);
    assert.equal(launches(), 1);
    assert.ok(v.activity?.events.some(e=>e.component==='C06'),'durable process activity replayed into a fresh worker');
    assert.equal(new Set(v.activity.events.map(e=>e.id)).size,v.activity.events.length);
    w = fresh;
  });

  it('(i, k) Insert Draft writes exactly the result into the ORIGINAL tab/document, records INSERTED_UNSENT, never submits; a second insert is refused even after restart', { timeout: 60000 }, async () => {
    assert.equal((await w.send({ type: 'INSERT_RETURN', returnId, userActivation: false })).code, 'NO_USER_ACTION');
    const r = await w.send({ type: 'INSERT_RETURN', returnId, userActivation: true });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.receipt, { returnId, runId, sha256: sha(EXPECTED), bytes: Buffer.byteLength(EXPECTED), insertionMode: 'DOM_TEXTAREA', editor: 'TEXTAREA', readback: 'MATCH', submission: 'NOT_SUBMITTED_BY_EXTENSION' });
    const ins = w.st.injections.filter((i) => i.func === 'insertInPage');
    assert.equal(ins.length, 1); assert.deepEqual(JSON.parse(JSON.stringify(ins[0].args)), [EXPECTED, 'nonce-7-a']);
    assert.ok(w.st.injections.every((i) => i.func === 'captureInPage' || i.func === 'insertInPage'), 'no other page function exists: nothing can press Enter or click Send');
    assert.equal((await w.workflow()).phase, 'INSERTED_UNSENT');
    const other = makeWorker(); other.tab(7, { selection: SELECTION, composer: '' });
    await other.workflow();
    assert.equal((await other.send({ type: 'INSERT_RETURN', returnId, userActivation: true })).code, 'ALREADY_INSERTED');
  });

  it('(d) daemon killed: the next panel request restarts it through the host; the immutable result and its receipt survive; nothing is relaunched', { timeout: 90000 }, async () => {
    const previousRuntime = runtime(), pid0 = previousRuntime.pid;
    await killDaemon(previousRuntime);
    assert.equal(alive(pid0), false);
    const fresh = makeWorker(); fresh.tab(7, { selection: SELECTION });
    const v = await fresh.workflow();
    assert.notEqual(runtime().pid, pid0, 'a new daemon process');
    assert.equal(v.phase, 'INSERTED_UNSENT'); assert.equal(v.ret.text, EXPECTED); assert.equal(v.ret.returnId, returnId);
    assert.equal(launches(), 1); assert.equal(runs(), 1);
  });

  it('(f) stale capture / changed tab or document never dispatch; a changed target is RETURN_STALE and an explicit rebind reuses the result without re-running', { timeout: 180000 }, async () => {
    const x = makeWorker();
    x.tab(8, { selection: 'second task' });
    await x.click(8);
    let v = await x.workflow();
    assert.equal(v.phase, 'CAPTURED');
    const run = (cap) => x.send({ type: 'RUN', captureId: cap, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
    const runsBefore = runs();
    x.st.tabs.get(8).url = 'https://chatgpt.com/c/another-conversation';
    assert.equal((await run(v.capture.captureId)).code, 'TAB_CHANGED');
    x.st.tabs.get(8).url = SRC; x.st.tabs.get(8).nonce = 'nonce-8-reloaded';
    assert.equal((await run(v.capture.captureId)).code, 'DOCUMENT_CHANGED');
    x.st.tabs.get(8).active = false;
    assert.equal((await run(v.capture.captureId)).code, 'TAB_CHANGED');
    assert.equal((await run('cap.' + 'a'.repeat(32))).code, 'CAPTURE_NOT_FOUND');
    assert.equal(runs(), runsBefore, 'no refusal created a run');
    // a new page for the same tab: capture again, run, then the user navigates away before inserting
    Object.assign(x.st.tabs.get(8), { active: true, nonce: 'nonce-8-b', documentId: 'DOC8B' });
    await x.click(8);
    v = await x.workflow();
    const started = await run(v.capture.captureId);
    assert.equal(started.ok, true, JSON.stringify(started));
    const done = await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN']);
    assert.equal(done.v.phase, 'RETURN_READY');
    const launched = launches();
    x.st.tabs.get(8).url = 'https://chatgpt.com/c/navigated-away';
    const stale = await x.send({ type: 'INSERT_RETURN', returnId: done.v.ret.returnId, userActivation: true });
    assert.equal(stale.code, 'RETURN_STALE');
    assert.equal((await x.workflow()).phase, 'RETURN_STALE');
    assert.equal(x.st.injections.filter((i) => i.func === 'insertInPage').length, 0, 'nothing was written anywhere');
    // explicit rebind to the conversation now open in tab 9 (the user clicked the toolbar there with nothing selected)
    x.tab(9, { url: 'https://chatgpt.com/c/target', documentId: 'DOC9', nonce: 'nonce-9' });
    await x.click(9);
    assert.equal((await x.workflow()).phase, 'RETURN_STALE', 'an empty-selection toolbar click does not discard the waiting result');
    assert.equal((await x.send({ type: 'REBIND_RETURN', returnId: done.v.ret.returnId, tabId: 9, userActivation: false })).code, 'NO_USER_ACTION');
    assert.equal((await x.send({ type: 'REBIND_RETURN', returnId: done.v.ret.returnId, tabId: 9, userActivation: true })).ok, true);
    assert.equal((await x.workflow()).phase, 'RETURN_READY');
    const ins = await x.send({ type: 'INSERT_RETURN', returnId: done.v.ret.returnId, userActivation: true });
    assert.equal(ins.ok, true, JSON.stringify(ins));
    assert.equal(x.st.tabs.get(9).composer, 'second task\n'); assert.equal(x.st.tabs.get(8).composer, undefined);
    assert.equal(launches(), launched, 'rebinding never re-ran the operation');
  });

  it('SW-065 paste input -> Run -> Copy Result; a refused Insert Draft keeps the result, its full detail and Copy Result; nothing is re-run; a retry inserts', { timeout: 180000 }, async () => {
    const x = makeWorker();
    // The user clicked ChatGPT's Copy button (Markdown source), then the toolbar icon on that conversation (no selection), then pasted into the panel.
    const MD = '## Plan\n\n1. Read `README.txt`\n2. **Summarise** it\n\n```bash\nnpm test\n```\n\nUnicode: é 世界 🚀\ttab  \n  indented line';
    x.tab(12, { url: 'https://chatgpt.com/c/sw065-paste', documentId: 'DOC12', nonce: 'nonce-12' });
    await x.click(12); // empty selection: the gesture still grants the tab
    const capsBefore = raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n;
    assert.equal((await x.send({ type: 'CAPTURE_PASTED', tabId: 12, text: MD, lineEndingsNormalized: 0, userActivation: false })).code, 'NO_USER_ACTION');
    const pasted = await x.send({ type: 'CAPTURE_PASTED', tabId: 12, text: MD, lineEndingsNormalized: 0, userActivation: true });
    assert.equal(pasted.ok, true, JSON.stringify(pasted));
    let v = await x.workflow();
    assert.equal(v.phase, 'CAPTURED', JSON.stringify(v.problem));
    assert.equal(v.capture.text, MD); assert.equal(v.capture.sha256, sha(MD)); assert.equal(v.capture.fidelity, 'PASTED_PLAIN_TEXT'); assert.equal(v.capture.source, 'https://chatgpt.com/c/sw065-paste');
    assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, capsBefore + 1);
    assert.equal(fs.readFileSync(dbFile).includes(Buffer.from('Summarise')), false, 'the pasted text is encrypted at rest like a selection');
    // the same paste again (a duplicate action) is the same durable capture, not a second one
    assert.equal((await x.send({ type: 'CAPTURE_PASTED', tabId: 12, text: MD, lineEndingsNormalized: 0, userActivation: true })).ok, true);
    assert.equal((await x.workflow()).capture.captureId, v.capture.captureId); assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, capsBefore + 1);
    const run = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
    assert.equal(run.ok, true, JSON.stringify(run));
    v = (await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN'])).v;
    assert.equal(v.phase, 'RETURN_READY');
    const EXPECTED_MD = MD + '\n';
    assert.equal(v.ret.text, EXPECTED_MD, 'the Markdown went to the operation and came back byte for byte');
    const launched = launches();
    // Copy Result: exact immutable bytes, nothing inserted, no receipt, the phase is unchanged
    assert.equal((await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: false })).code, 'NO_USER_ACTION');
    const c1 = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.deepEqual(c1, { ok: true, type: 'RETURN_TEXT', returnId: v.ret.returnId, runId: run.runId, text: EXPECTED_MD, sha256: sha(EXPECTED_MD), bytes: Buffer.byteLength(EXPECTED_MD) });
    assert.equal((await x.workflow()).phase, 'RETURN_READY');
    assert.equal(raw('SELECT COUNT(*) n FROM return_receipts WHERE return_id=?', v.ret.returnId)[0].n, 0, 'copying records no insertion receipt');
    assert.equal(x.st.injections.filter((i) => i.func === 'insertInPage').length, 0);
    // the live editor refuses the draft (what the user saw): READBACK_MISMATCH, rolled back
    const diag = 'S=STABLE E=96 O=95 F=41 X=NEWLINE C=END D=1A2B3C4D.811C9DC5 P=0 R=1';
    x.st.tabs.get(12).insertResult = { ok: false, code: 'READBACK_MISMATCH', restored: true, diag };
    const failed = await x.send({ type: 'INSERT_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.equal(failed.code, 'READBACK_MISMATCH');
    assert.equal(failed.diag.note, `DRAFT_RESTORED ${diag}`, 'the restore verdict and the page diag both reach the panel');
    for (let i = 0; i < 2; i += 1) { // the failure stays in the view across refreshes (it was only in one reply before)
      const after = await x.workflow();
      assert.equal(after.phase, 'INSERT_FAILED'); assert.equal(after.ret.text, EXPECTED_MD, 'the result is kept');
      assert.equal(after.problem.code, 'READBACK_MISMATCH'); assert.equal(after.problem.note, `DRAFT_RESTORED ${diag}`); assert.equal(after.problem.correlationId, failed.diag.correlationId);
      assert.match(after.problem.action, /Copy Result/);
    }
    const c2 = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.equal(c2.text, EXPECTED_MD, 'Copy Result is immediately available after the failure, same bytes');
    assert.equal(launches(), launched, 'the coding agent was not run again');
    assert.equal(x.st.tabs.get(12).composer, undefined, 'nothing was left in the message box');
    // a retry once the editor accepts it: inserted exactly once, never submitted; Copy Result still works afterwards
    delete x.st.tabs.get(12).insertResult;
    const ok = await x.send({ type: 'INSERT_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.equal(ok.ok, true, JSON.stringify(ok)); assert.equal(ok.receipt.submission, 'NOT_SUBMITTED_BY_EXTENSION');
    assert.equal(x.st.tabs.get(12).composer, EXPECTED_MD);
    const done = await x.workflow();
    assert.equal(done.phase, 'INSERTED_UNSENT'); assert.equal(done.problem, null, 'a success clears the kept failure');
    assert.equal((await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true })).text, EXPECTED_MD);
    assert.equal((await x.send({ type: 'INSERT_RETURN', returnId: v.ret.returnId, userActivation: true })).code, 'ALREADY_INSERTED', 'replay prevention unchanged');
    assert.equal(launches(), launched);
  });

  // ------------------------------------------------------------------------------------------------------------------------------------------
  // SW-066 CONTENT FIDELITY. The fixtures are LITERALS, and their byte counts and SHA-256 digests are PINNED constants computed once, outside this file and
  // outside the product (node crypto over the literal). Every stage is compared with those constants and with Buffers built from the literals, never with
  // another value derived from the string the pipeline just produced, so a transformation anywhere (trim, CRLF, Unicode normalization, fence stripping,
  // re-encoding) fails here instead of being echoed back as "equal".
  // ------------------------------------------------------------------------------------------------------------------------------------------
  const FID_SRC = '# Release notes\n\n\n```ts\nfunction f() {\n\treturn "é 世界 🚀";\n}\n```\n\n    four-space indented block\n\n~~~python\n  print("x")\n~~~\n\n\n\nTrailing spaces here  \n\n';
  const FID_SRC_SHA = '4472834bf42c0f142ad8c2c2399298aca7b761394ff88ff75cda868e117c02e5'; const FID_SRC_BYTES = 157; const FID_LF_COUNT = 19;
  const FID_RESULT_SHA = '5f135141be5b4f926e7e1467987870407d6ebcd46a55a37f075d39d95a609a7e'; const FID_RESULT_BYTES = 158; // the benign operation appends exactly one LF
  // What a page selection yields for the same message: the displayed text, with no ``` / ~~~ markers (a code block shows its language label and its code).
  const FID_REN = 'Release notes\n\nts\nfunction f() {\n\treturn "é 世界 🚀";\n}\n\nfour-space indented block\n\nprint("x")\n\nTrailing spaces here';
  const FID_REN_SHA = '99bda36ed0e71815eb4f982d14d92e78f4a548cbd596e767cd6a2212fa0be5ca'; const FID_REN_BYTES = 121;
  const FID_REN_RESULT_SHA = 'b7a6ddf071348220f8c09a61156401c1bfee21cd9ee3474f003a9214ac434241';

  it('SW-066 fixtures are exactly the pinned bytes (guards the guard: an editor or checkout that rewrote the literals fails here first)', () => {
    assert.equal(Buffer.byteLength(FID_SRC), FID_SRC_BYTES); assert.equal(sha(FID_SRC), FID_SRC_SHA); assert.equal((FID_SRC.match(/\n/g) ?? []).length, FID_LF_COUNT);
    assert.equal(FID_SRC.includes('\r'), false); assert.equal(FID_SRC.includes('\t'), true); assert.ok(FID_SRC.includes('```ts\n') && FID_SRC.includes('~~~python\n') && FID_SRC.includes('\n\n\n\n') && FID_SRC.endsWith('  \n\n'));
    assert.equal(Buffer.byteLength(FID_REN), FID_REN_BYTES); assert.equal(sha(FID_REN), FID_REN_SHA); assert.equal(FID_REN.includes('```') || FID_REN.includes('~~~'), false);
    assert.equal(sha(FID_SRC + '\n'), FID_RESULT_SHA); assert.equal(sha(FID_REN + '\n'), FID_REN_RESULT_SHA);
  });

  it('SW-066 RENDERED SELECTION: lost Markdown is reported as a SOURCE LIMITATION and is never reconstructed; the operation echoes what it was given', { timeout: 180000 }, async () => {
    const x = makeWorker();
    x.tab(13, { url: 'https://chatgpt.com/c/sw066-rendered', documentId: 'DOC13', nonce: 'nonce-13', selection: FID_REN });
    await x.click(13);
    const held = await x.send({ type: 'GET_CAPTURE' });
    assert.equal(held.view.fidelity, 'CAPTURED_RENDERED_TEXT'); assert.equal(held.view.lineEndingsNormalized, 0, 'a selection is never rewritten');
    assert.ok(held.view.warnings.some((w) => w.startsWith('RENDERED_TEXT_NOT_SOURCE_MARKDOWN')), 'the limitation is stated with the capture');
    let v = await x.workflow();
    assert.equal(v.phase, 'CAPTURED', JSON.stringify(v.problem));
    assert.equal(v.capture.fidelity, 'CAPTURED_RENDERED_TEXT'); assert.equal(v.capture.lineEndingsNormalized, 0);
    assert.equal(v.capture.sha256, FID_REN_SHA); assert.equal(v.capture.bytes, FID_REN_BYTES); assert.deepEqual(Buffer.from(v.capture.text, 'utf8'), Buffer.from(FID_REN, 'utf8'));
    assert.equal(v.capture.text.includes('```') || v.capture.text.includes('~~~'), false, 'no fence appears from nowhere');
    const run = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
    assert.equal(run.ok, true, JSON.stringify(run));
    v = (await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN'])).v;
    assert.equal(v.phase, 'RETURN_READY');
    assert.equal(v.ret.sha256, FID_REN_RESULT_SHA); assert.deepEqual(Buffer.from(v.ret.text, 'utf8'), Buffer.from(FID_REN + '\n', 'utf8'));
    assert.notEqual(v.ret.sha256, FID_RESULT_SHA, 'the result is NOT the original Markdown: the fences were never in the input, so the echo cannot contain them (a source limitation, not output corruption)');
    assert.equal(v.ret.text.includes('```'), false);
    assert.equal((await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true })).sha256, FID_REN_RESULT_SHA);
  });

  it('SW-066 PASTED MARKDOWN round trip: raw Markdown -> validation -> daemon persistence -> CLI stdin -> actual output -> immutable result -> Copy Result, byte for byte; refusals and duplicates', { timeout: 240000 }, async () => {
    const x = makeWorker();
    x.tab(14, { url: 'https://chatgpt.com/c/sw066-pasted', documentId: 'DOC14', nonce: 'nonce-14' });
    await x.click(14); // grants the tab (empty selection)
    // What the Windows clipboard holds for this Markdown, and the panel's one deliberate change (CRLF/CR -> LF), counted independently of the product.
    const CLIPBOARD_TEXT = FID_SRC.split('\n').join('\r\n');
    assert.equal(Buffer.byteLength(CLIPBOARD_TEXT), FID_SRC_BYTES + FID_LF_COUNT);
    const normalized = CLIPBOARD_TEXT.split('\r\n').join('\n');
    assert.equal(sha(normalized), FID_SRC_SHA, 'only line breaks differ between the clipboard text and the source');
    const caps0 = raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n;
    const pasted = await x.send({ type: 'CAPTURE_PASTED', tabId: 14, text: normalized, lineEndingsNormalized: FID_LF_COUNT, userActivation: true });
    assert.equal(pasted.ok, true, JSON.stringify(pasted));
    let v = await x.workflow();
    assert.equal(v.phase, 'CAPTURED', JSON.stringify(v.problem));
    // input validation / acquisition: provenance and the recorded normalization are durable, not panel memory
    assert.equal(v.capture.fidelity, 'PASTED_PLAIN_TEXT'); assert.equal(v.capture.lineEndingsNormalized, FID_LF_COUNT);
    assert.deepEqual(Buffer.from(v.capture.text, 'utf8'), Buffer.from(FID_SRC, 'utf8')); assert.equal(v.capture.sha256, FID_SRC_SHA); assert.equal(v.capture.bytes, FID_SRC_BYTES);
    // daemon persistence: digest and size recorded by the daemon, text sealed (no plaintext of any fixture line in the database file)
    const capRow = raw('SELECT text_sha256 AS sha256, text_bytes AS bytes FROM capture_snapshots WHERE capture_id=?', v.capture.captureId)[0];
    assert.deepEqual({ ...capRow }, { sha256: FID_SRC_SHA, bytes: FID_SRC_BYTES });
    assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, caps0 + 1);
    const dbBytes = fs.readFileSync(dbFile);
    for (const canary of ['four-space indented block', 'Release notes', '~~~python']) assert.equal(dbBytes.includes(Buffer.from(canary)), false, `sealed at rest: ${canary}`);
    // duplicates: the same paste again is the same capture
    assert.equal((await x.send({ type: 'CAPTURE_PASTED', tabId: 14, text: normalized, lineEndingsNormalized: FID_LF_COUNT, userActivation: true })).ok, true);
    assert.equal((await x.workflow()).capture.captureId, v.capture.captureId); assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, caps0 + 1);
    const l0 = launches();
    const run = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
    assert.equal(run.ok, true, JSON.stringify(run));
    const run2 = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
    assert.equal(run2.runId, run.runId, 'a duplicate Run is the same run');
    v = (await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN'])).v;
    assert.equal(v.phase, 'RETURN_READY');
    assert.equal(launches(), l0 + 1, 'exactly one process launch for two clicks');
    // CLI stdin: the prompt snapshot, the transport and the delivered byte count (independent of the text the worker shows)
    const launch = raw('SELECT prompt_sha256, prompt_bytes, input_transport FROM run_launches WHERE run_id=?', run.runId)[0];
    assert.deepEqual({ ...launch }, { prompt_sha256: FID_SRC_SHA, prompt_bytes: FID_SRC_BYTES, input_transport: 'STDIN' });
    const out = raw('SELECT stdin_status, stdin_bytes_written, stdout_sha256, stdout_bytes, stdout_truncated, final_message, exit_code FROM run_outcomes WHERE run_id=?', run.runId)[0];
    assert.equal(out.stdin_status, 'DELIVERED_EOF'); assert.equal(out.stdin_bytes_written, FID_SRC_BYTES, 'every source byte reached the CLI, and no other byte');
    // ACTUAL CLI output: the exact JSONL the benign operation writes, rebuilt from the fixture literal (JSON string escaping is the only encoding in play)
    const frames = [
      '{"type":"thread.started","thread_id":"reference-thread"}', '{"type":"turn.started"}',
      `{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":${JSON.stringify(FID_SRC + '\n')}}}`,
      '{"type":"turn.completed","usage":{"input_tokens":0,"cached_input_tokens":0,"output_tokens":0}}',
    ].map((f) => f + '\n').join('');
    assert.equal(out.stdout_truncated, 0); assert.equal(out.stdout_bytes, Buffer.byteLength(frames)); assert.equal(out.stdout_sha256, sha(frames), 'the actual CLI stdout, byte for byte');
    assert.equal(out.final_message, FID_SRC + '\n');
    // immutable result snapshot
    const snap = raw('SELECT text_sha256, text_bytes, text_content FROM return_snapshots WHERE run_id=?', run.runId)[0];
    assert.deepEqual({ text_sha256: snap.text_sha256, text_bytes: snap.text_bytes }, { text_sha256: FID_RESULT_SHA, text_bytes: FID_RESULT_BYTES });
    assert.deepEqual(Buffer.from(snap.text_content, 'utf8'), Buffer.concat([Buffer.from(FID_SRC, 'utf8'), Buffer.from([0x0a])]));
    assert.throws(() => { const db = new DatabaseSync(dbFile); try { db.prepare('UPDATE return_snapshots SET text_content=? WHERE run_id=?').run('tampered', run.runId); } finally { db.close(); } }, /RETURN_SNAPSHOT_IMMUTABLE/);
    // panel view = snapshot
    assert.equal(v.ret.sha256, FID_RESULT_SHA); assert.equal(v.ret.bytes, FID_RESULT_BYTES); assert.deepEqual(Buffer.from(v.ret.text, 'utf8'), Buffer.from(snap.text_content, 'utf8'));
    // Copy Result: the worker releases the immutable bytes (the panel writes them to the clipboard; the Chromium probe measures that last hop)
    const copy = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.equal(copy.ok, true, JSON.stringify(copy));
    assert.deepEqual(Buffer.from(copy.text, 'utf8'), Buffer.concat([Buffer.from(FID_SRC, 'utf8'), Buffer.from([0x0a])]), 'the copied bytes are the source bytes plus the one LF the operation appends');
    assert.equal(copy.sha256, FID_RESULT_SHA); assert.equal(copy.bytes, FID_RESULT_BYTES);

    // ---- negatives ----
    // incorrect digest / size / forged normalization at the daemon boundary (raw requests with the real session)
    const conn = await callNativeHost(paths.nativeHostEntry, paths.hostConfig, ORIGIN, { v: 1, type: 'CONNECT' });
    assert.equal(conn.ok, true, JSON.stringify(conn));
    const binding = { tabId: 14, windowId: 1, frameId: 0, documentId: 'DOC14', nonce: 'nonce-14', sourceUrl: 'https://chatgpt.com/c/sw066-pasted' };
    const post = async (body) => { const r = await fetch(`http://127.0.0.1:${conn.port}/v1/captures`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN, authorization: `Bearer ${conn.bearerToken}` }, body: JSON.stringify(body) }); return { status: r.status, json: await r.json().catch(() => ({})) }; };
    const base = { schemaVersion: 1, text: FID_SRC.replace('Release', 'Releasf'), sha256: FID_SRC_SHA, bytes: FID_SRC_BYTES, fidelity: 'PASTED_PLAIN_TEXT', binding };
    const caps1 = raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n;
    assert.equal((await post(base)).status, 400, 'text that does not match its digest is never stored');
    assert.equal((await post({ ...base, text: FID_SRC, bytes: FID_SRC_BYTES + 1 })).status, 400, 'a wrong byte count is refused');
    assert.equal((await post({ ...base, text: CLIPBOARD_TEXT, sha256: sha(CLIPBOARD_TEXT), bytes: Buffer.byteLength(CLIPBOARD_TEXT) })).status, 400, 'a pasted capture that still has CR is refused, never guessed');
    assert.equal((await post({ ...base, text: FID_REN, sha256: FID_REN_SHA, bytes: FID_REN_BYTES, fidelity: 'CAPTURED_RENDERED_TEXT', lineEndingsNormalized: 3 })).status, 400, 'a rendered selection cannot claim a normalization');
    assert.equal((await post({ ...base, text: FID_SRC, fidelity: 'PASTED_MARKDOWN' })).status, 400, 'an unknown fidelity (e.g. an unverifiable "Markdown" claim) is refused');
    assert.equal((await post({ ...base, text: FID_SRC, lineEndingsNormalized: -1 })).status, 400);
    assert.equal(raw('SELECT COUNT(*) n FROM capture_snapshots')[0].n, caps1, 'none of the refused captures was stored');
    // unauthorized / unknown / replayed return operations release nothing
    const noAct = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: false }); assert.equal(noAct.code, 'NO_USER_ACTION'); assert.equal(noAct.text, undefined);
    const other = await x.send({ type: 'COPY_RETURN', returnId: 'ret.' + '0'.repeat(32), userActivation: true }); assert.equal(other.ok, false); assert.equal(other.text, undefined);
    const smuggle = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true, text: 'attacker text' }); assert.equal(smuggle.ok, false); assert.equal(smuggle.text, undefined);
    // stale source: the conversation page changed after the run; the result is NOT written into the new document, and the immutable result is unchanged
    const tab = x.st.tabs.get(14); tab.documentId = 'DOC14-NEW'; tab.nonce = 'nonce-14-new';
    const stale = await x.send({ type: 'INSERT_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.equal(stale.ok, false, 'a changed document is never written to'); assert.equal(tab.composer, undefined);
    const after = await x.send({ type: 'COPY_RETURN', returnId: v.ret.returnId, userActivation: true });
    assert.equal(after.sha256, FID_RESULT_SHA, 'Copy Result still releases the same immutable bytes after a stale target');
    assert.equal(launches(), l0 + 1, 'nothing was re-run by any of the above');
  });

  it('(risk) an operation without a run-click grant waits for the separate LOCAL confirmation; the browser cannot approve it', { timeout: 150000 }, async () => {
    const x = makeWorker();
    x.tab(10, { selection: 'risky task', documentId: 'DOC10', nonce: 'nonce-10' });
    await x.click(10);
    const v = await x.workflow();
    const r = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN_RISK, operationId: OP, userActivation: true });
    assert.equal(r.ok, true); assert.equal(r.consent, 'LOCAL_CONFIRM'); assert.equal(r.lifecycleState, 'AWAITING_USER_APPROVAL');
    assert.equal((await x.workflow()).phase, 'AWAITING_RISK_APPROVAL');
    const l0 = launches();
    await sleep(1500);
    assert.equal(launches(), l0, 'nothing starts without the local confirmation');
    const out = [];
    const n = await confirm(ROOT, { dpapi: windowsDpapi, registry: { query: () => undefined, set() {}, remove() {} }, out: (l) => out.push(l), now: Date.now }, async () => 'yes', dataRoot);
    assert.equal(n, 1, out.join('\n'));
    assert.match(out.join('\n'), new RegExp(`PENDING run=${r.runId} project=${PROJECT} operation=${PLUGIN_RISK}/${OP} effect=read`));
    const done = await x.until(['RETURN_READY', 'FAILED', 'UNKNOWN']);
    assert.equal(done.v.phase, 'RETURN_READY');
    assert.deepEqual(raw("SELECT reason FROM run_events WHERE run_id=? AND state='QUEUED'", r.runId), [{ reason: 'LOCAL_RISK_CONFIRMATION' }]);
  });

  it('B5 a mutation whose reply times out is not automatically retried or relaunched', { timeout: 120000 }, async () => {
    const x=makeWorker();x.tab(12,{selection:'lost run reply',documentId:'DOC12',nonce:'nonce-12'});
    await x.click(12);const v=await x.workflow(),r0=runs(),l0=launches();
    x.st.loseRunResponse=true;
    const result=await x.send({type:'RUN',captureId:v.capture.captureId,projectId:PROJECT,pluginId:PLUGIN,operationId:OP,userActivation:true});
    assert.equal(result.code,'DAEMON_TIMEOUT','a committed mutation with no receipt remains uncertain to the caller');
    const done=await x.until(['RETURN_READY','FAILED','UNKNOWN']);assert.equal(done.v.phase,'RETURN_READY');
    assert.equal(runs(),r0+1);assert.equal(launches(),l0+1);
    assert.equal(x.st.requests.filter(r=>/^\/v1\/captures\/[^/]+\/run$/.test(r.path)).length,1,'snapshot recovery must never replay a timed-out mutation');
  });

  it('(g, h) a revoked grant, an expired capture and a revoked installation are refused with no run and no child process', { timeout: 120000 }, async () => {
    const x = makeWorker();
    x.tab(11, { selection: 'after revocation', documentId: 'DOC11', nonce: 'nonce-11' });
    await x.click(11);
    const v = await x.workflow();
    await killDaemon();
    const l = await openLedger();
    try {
      for (const g of l.findGrants(installation.principalId, PROJECT, PLUGIN, OP)) l.revokeGrant(g.grantId);
    } finally { l.close(); }
    const r0 = runs(); const l0 = launches();
    const r = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, userActivation: true });
    assert.equal(r.code, 'OPERATION_NOT_SELECTED', 'the revoked operation is no longer offered');
    assert.equal(runs(), r0); assert.equal(launches(), l0);
    // expired capture (TTL passed while the daemon was down)
    const stalePort = runtime().port;
    await killDaemon();
    const db = new DatabaseSync(dbFile); try { db.prepare("UPDATE capture_snapshots SET expires_at='2000-01-01T00:00:00.000Z' WHERE capture_id=?").run(v.capture.captureId); } finally { db.close(); }
    // A stale endpoint need not refuse immediately: a reused/hung listener can
    // accept the connection without answering. Exercise the real fetch timeout.
    let staleRequests = 0;
    const stale = http.createServer(() => { staleRequests += 1; });
    await new Promise((resolve, reject) => { stale.once('error', reject); stale.listen(stalePort, '127.0.0.1', resolve); });
    let e;
    try { e = await x.send({ type: 'RUN', captureId: v.capture.captureId, projectId: PROJECT, pluginId: PLUGIN_RISK, operationId: OP, userActivation: true }); }
    finally { stale.closeAllConnections(); await new Promise(resolve => stale.close(resolve)); }
    if(e.code!=='CAPTURE_EXPIRED'){
      preserveFailure=true;
      fs.writeFileSync(path.join(dataRoot,'expiry-failure.json'),JSON.stringify({code:e.code,requests:x.st.requests,hostCalls,diagnostics:await x.send({type:'GET_DIAGNOSTICS'}),runs:runs(),launches:launches(),expectedRuns:r0,expectedLaunches:l0},null,2));
    }
    assert.equal(e.code, 'CAPTURE_EXPIRED', 'an expired, unused capture cannot run'); assert.equal(runs(), r0);
    assert.equal(staleRequests, 1, 'only the read-only snapshot probes the stale endpoint');
    assert.equal(launches(), l0, 'reconnection must not execute the expired capture');
    // revoked installation: the host cannot obtain a session any more
    await killDaemon();
    const l2 = await openLedger(); try { assert.equal(l2.revokeInstallation(installation.installationId, new Date().toISOString()), true); } finally { l2.close(); }
    const y = makeWorker();
    const vy = await y.workflow();
    assert.equal(vy.phase, 'REPAIR'); assert.equal(vy.problem.code, 'SESSION_REFUSED');
    assert.equal(runs(), r0); assert.equal(launches(), l0);
  });

  it('(adversarial) no bearer, installation secret, captured text or source URL appears in worker diagnostics, daemon logs or the host log', async () => {
    const x = makeWorker();
    const diag = await x.send({ type: 'GET_DIAGNOSTICS' });
    const logs = fs.readdirSync(path.join(dataRoot, 'logs')).map((f) => fs.readFileSync(path.join(dataRoot, 'logs', f), 'utf8')).join('\n');
    assert.ok(logs.includes('SESSION_ISSUED') && logs.includes('DAEMON_START_REQUESTED'), 'the logs are real');
    for (const [label, canary] of [['secret', secret], ['selection', 'Summarise README'], ['source url', 'b08-conversation'], ['risky', 'risky task']]) {
      assert.equal(logs.includes(canary), false, `daemon/host logs contain ${label}`);
      assert.equal(String(diag.text).includes(canary), false, `worker export contains ${label}`);
    }
    for (const m of logs.matchAll(/"bearer[^"]*":"([^"]+)"/gi)) assert.equal(m[1], '[REDACTED]');
    assert.equal(fs.readFileSync(paths.hostConfig, 'utf8').includes(secret), false, 'the host config holds only the DPAPI blob');
  });
});
