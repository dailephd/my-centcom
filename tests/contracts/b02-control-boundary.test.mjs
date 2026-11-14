import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';

/** SW-062: input that is not a recognisable message stays INVALID_REQUEST; a recognised message with a bad field is INVALID_FIELD (the field is named in the diag). */
const KNOWN_TYPES = new Set(['PAIR', 'PREPARE', 'CAPTURE', 'GET_CAPTURE', 'DISPATCH', 'PREPARE_RETURN', 'GET_RETURN', 'INSERT_RETURN', 'GET_STATUS', 'APPROVE', 'CANCEL', 'DISCONNECT', 'GET_DIAGNOSTICS', 'GET_WORKFLOW', 'RUN', 'REBIND_RETURN', 'SET_DEFAULT', 'DISMISS', 'REPAIR']); // SW-062 workflow messages
const badCode = (m) => (m === null || typeof m !== 'object' || Array.isArray(m) || Object.prototype.toString.call(m) !== '[object Object]' || typeof m.type !== 'string' || !KNOWN_TYPES.has(m.type) ? 'INVALID_REQUEST' : 'INVALID_FIELD');


/** SW-062: failures now carry a public `diag`. The legacy assertions compare the typed reply only, so the diag is split off here and kept in globalThis.__lastDiag for the SW-062 suite. */
function stripDiag(r) {
  const c = JSON.parse(JSON.stringify(r));
  if (c && c.ok === false) { globalThis.__lastDiag = c.diag; delete c.diag; }
  return c;
}


/**
 * SW-036 control-boundary contract: static restrictions on the secure extension sources plus the
 * secure worker's message, sender and response contracts, exercised in-memory with a fake chrome and
 * a fake fetch. Requires neither the secure extension build, a browser, nor a daemon.
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ext = path.join(root, 'apps', 'extension');
const read = (...p) => fs.readFileSync(path.join(ext, ...p), 'utf8');

const EXT_ID = 'a'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const PANEL = `${ORIGIN}/sidepanel/index.html`;
const PORT = 41234;
const ENDPOINT = `http://127.0.0.1:${PORT}`;

describe('SW-036 static control-boundary restrictions', () => {
  const manifest = JSON.parse(read('manifest.secure.json'));
  const worker = read('src', 'background', 'secureWorker.ts');
  const panelTs = read('src', 'sidepanel', 'main.ts');
  const panelHtml = read('src', 'sidepanel', 'index.html');
  const build = read('scripts', 'build.mjs');

  it('manifest is a narrow MV3 secure variant: exactly sidePanel + activeTab + scripting (SW-056 B04 migration), loopback host only, no persistent page reach', () => {
    assert.equal(manifest.manifest_version, 3);
    // B02 pinned ['sidePanel'] for a control-only variant (SW-036 deferred activeTab/scripting to B04 DOM capture). B04 needs exactly these three, no more.
    assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
    assert.deepEqual(manifest.side_panel, { default_path: 'sidepanel/index.html' });
    assert.equal(manifest.background.service_worker, 'background.js');
    for (const forbidden of ['content_scripts', 'externally_connectable', 'web_accessible_resources', 'optional_permissions', 'optional_host_permissions', 'commands', 'declarative_net_request']) {
      assert.equal(forbidden in manifest, false, forbidden);
    }
    const text = JSON.stringify(manifest).toLowerCase();
    // 'activetab' and 'scripting' are now the two approved additions; every other escalation stays forbidden (and a few more are now named explicitly).
    for (const bad of ['chatgpt', 'openai', '"tabs"', 'webrequest', 'cookies', 'storage', '<all_urls>', '*://', 'localhost', 'debugger', 'unlimitedstorage']) {
      assert.equal(text.includes(bad), false, bad);
    }
    // no persistent ChatGPT or wildcard host reach: capture of a page needs a per-gesture grant, never a standing host permission
    assert.equal(manifest.host_permissions.every((h) => h === 'http://127.0.0.1/*'), true);
    assert.equal(manifest.host_permissions.length, 1);
  });

  it('worker owns HTTP with redirect refusal, no credentials, and an exact thirteen-message allowlist (GET_DIAGNOSTICS added in SW-062: read-only, carries no field) (PREPARE added in SW-054; CAPTURE, GET_CAPTURE, DISPATCH in SW-056; PREPARE_RETURN, GET_RETURN, INSERT_RETURN in SW-058)', () => {
    assert.match(worker, /redirect: 'error'/);
    assert.match(worker, /credentials: 'omit'/);
    assert.match(worker, /sender\.id !== chrome\.runtime\.id/);
    const types = [...worker.matchAll(/\{\s*type:\s*'([A-Z_]+)'/g)].map((m) => m[1]);
    // still an exact allowlist, not a count: the six B02/SW-054 messages, the three B04 capture/preview/dispatch messages, plus ONLY the three B05
    // return messages (SW-058): prepare a return snapshot of a run, preview the held one, insert it as a draft
    // SW-065 (deliberate change of this pin): exactly two more messages. CAPTURE_PASTED carries the text the USER pasted into the panel (like PREPARE's
    // prompt, it is user input, bound to a granted tab, previewed before Run); COPY_RETURN names a return id and a user-action flag only.
    assert.deepEqual([...new Set(types)].sort(), ['APPROVE', 'CANCEL', 'CAPTURE', 'CAPTURE_PASTED', 'CODING_ACTION', 'CODING_STATUS', 'COMMAND_CENTER', 'CONNECTED_TOOLS', 'COPY_RETURN', 'DISCONNECT', 'DISMISS', 'DISPATCH', 'GET_CAPTURE', 'GET_DIAGNOSTICS', 'GET_RETURN', 'GET_STATUS', 'GET_WORKFLOW', 'INSERT_RETURN', 'PAIR', 'PREPARE', 'PREPARE_RETURN', 'REBIND_RETURN', 'REPAIR', 'REVIEWED_COMMIT', 'REVIEWED_PATCH', 'RUN', 'RUN_CODING', 'RUN_TRUSTED_CODING', 'SET_DEFAULT', 'SET_TASK', 'TRUSTED_CLI_REVIEW', 'TRUSTED_CONSENT']);
    // the new messages carry ids and a user-action flag only: no field can hold text to insert
    for (const k of ['PREPARE_RETURN', 'GET_RETURN', 'INSERT_RETURN', 'COPY_RETURN']) assert.equal(/text|prompt|markdown|content/i.test(new RegExp(`${k}: \\[([^\\]]*)\\]`).exec(worker)[1]), false, k + ' carries no text field');
    assert.deepEqual(/CAPTURE_PASTED: \[([^\]]*)\]/.exec(worker)[1].split(',').map((s) => s.trim().replace(/'/g, '')), ['lineEndingsNormalized', 'tabId', 'text', 'type', 'userActivation'], 'the paste message carries a tab id, the pasted text, the panel line-break normalization count (SW-066) and the user-action flag only');
    // no message can carry replacement text: DISPATCH names a capture id and ids only
    assert.equal(/text|prompt/i.test(/DISPATCH: \[([^\]]*)\]/.exec(worker)[1]), false);
    assert.equal(/CAPTURE: \[([^\]]*)\]/.exec(worker)[1].includes('text'), false);
    assert.equal((worker.match(/chrome\.runtime\.onMessage\.addListener/g) ?? []).length, 1);
    assert.equal(/onMessageExternal|onConnect|onConnectExternal/.test(worker), false);
    // the browser, not the worker, supplies Origin; status goes by JSON POST (SW-037)
    assert.equal(/headers\s*(\.|\[\s*['"])origin/i.test(worker), false, 'worker must never set Origin');
    assert.equal(/await http\([^)]*'GET'/.test(worker), false, 'no GET request is issued by the worker');
    assert.match(worker, /\/status`, s\.bearer, \{ schemaVersion: SCHEMA_VERSION_V1 \}/);
  });

  it('no sources touch storage, cookies, eval or injected HTML; privileged tab/scripting use is confined to one hardened worker call (SW-056 B04 migration)', () => {
    // B02 banned chrome.tabs / chrome.scripting / executeScript everywhere. B04 DOM capture legitimately needs them in the worker (and chrome.tabs.query in
    // the panel). The ban is therefore narrowed to an EXACT per-file API allowlist; everything else that was banned stays banned in all three sources.
    // strips block comments and line comments that start a line or follow whitespace; a '//' inside a URL string (https://...) is NOT a comment
    const strip = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
    const workerCode = strip(worker);
    const panelCode = strip(panelTs);
    for (const [name, src] of [['worker', workerCode], ['panel', panelCode], ['html', panelHtml]]) {
      for (const bad of ['chrome.storage', 'localStorage', 'sessionStorage', 'indexedDB', 'chrome.cookies', 'eval(', 'new Function', 'document.cookie', 'innerHTML', 'insertAdjacentHTML', 'chrome.debugger', 'nativeMessaging', 'child_process', 'chrome.webRequest', 'chrome.declarativeNetRequest', 'chrome.windows', 'chrome.history', 'chrome.downloads', 'chrome.tabCapture']) {
        assert.equal(src.includes(bad), false, `${name} must not contain ${bad}`);
      }
    }
    // ChatGPT is named only by the worker's single capture-allowlist literal; never by the panel or the page
    assert.equal(/chatgpt/i.test(panelTs + panelHtml), false);
    assert.equal((workerCode.match(/'https:\/\/chatgpt\.com'/g) ?? []).length, 1);
    assert.equal(/chatgpt/i.test(workerCode.replace(/'https:\/\/chatgpt\.com'/, '')), false);
    // exact Chrome API surface per file (type-only references such as chrome.runtime.MessageSender and chrome.tabs.Tab included)
    const apis = (src) => [...new Set(src.match(/chrome\.[A-Za-z]+\.[A-Za-z]+/g) ?? [])].sort();
    assert.deepEqual(apis(workerCode), ['chrome.action.onClicked', 'chrome.runtime.MessageSender', 'chrome.runtime.getURL', 'chrome.runtime.id', 'chrome.runtime.lastError', 'chrome.runtime.onMessage', 'chrome.runtime.sendNativeMessage', 'chrome.scripting.executeScript', 'chrome.sidePanel.open', 'chrome.sidePanel.setPanelBehavior', 'chrome.tabs.Tab', 'chrome.tabs.get']);
    // SW-065 (deliberate change of this pin): the panel reads its own manifest (read-only) to show which extension build is running
    assert.deepEqual(apis(panelCode), ['chrome.runtime.getManifest', 'chrome.runtime.sendMessage', 'chrome.tabs.query']);
    assert.deepEqual(apis(panelHtml), []);
    // exactly TWO injections (SW-058 added the insertion), each single tab, main frame only, isolated world, a function (never files or a code string), never all frames
    assert.equal((workerCode.match(/executeScript/g) ?? []).length, 2);
    assert.match(workerCode, /chrome\.scripting\.executeScript\(\{ target: \{ tabId, allFrames: false \}, func: captureInPage, world: 'ISOLATED' \}\)/);
    assert.match(workerCode, /chrome\.scripting\.executeScript\(\{ target: \{ tabId: h\.binding\.tabId, documentIds: \[h\.binding\.documentId\] \}, func: insertInPage, args: \[h\.text, h\.binding\.nonce\], world: 'ISOLATED' \}\)/);
    // (the exact call above already excludes files:/code: parameters; 'code:' is also a legitimate key in the page function's result objects)
    assert.equal((workerCode.match(/documentIds:/g) ?? []).length, 1, 'only the immutable captured document can receive insertion');
    assert.equal(/allFrames:\s*true|frameIds|world:\s*'MAIN'|injectImmediately|func:\s*new Function/.test(workerCode), false);
    // the worker reads exactly one tab by id; it never enumerates, opens, navigates or edits tabs; the panel only asks which tab is active
    assert.equal(/chrome\.tabs\.(query|create|update|remove|reload|executeScript|captureVisibleTab|sendMessage|connect)/.test(workerCode), false);
    assert.equal(/chrome\.tabs\.(get|create|update|remove|reload|executeScript|captureVisibleTab|sendMessage|connect)/.test(panelCode), false);
    assert.equal(/chrome\.scripting|executeScript/.test(panelCode + panelHtml), false, 'the panel never injects or scrapes a page');
  });

  it('side panel performs no HTTP and its page has no inline script, handler or remote URL', () => {
    assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/.test(panelTs), false);
    assert.equal(/bearer/i.test(panelTs), false, 'panel must never reference the bearer');
    assert.equal(/<script(?![^>]*\ssrc=)[^>]*>/i.test(panelHtml), false, 'no inline script');
    assert.equal(/\son[a-z]+\s*=/i.test(panelHtml), false, 'no inline event handler');
    assert.equal(/https?:\/\//i.test(panelHtml), false, 'no remote URL');
    assert.match(panelHtml, /<script type="module" src="main\.js"><\/script>/);
  });

  it('build.mjs keeps the fixture build as default and makes --secure explicit opt-in', () => {
    assert.match(build, /args\.includes\('--secure'\)/);
    assert.match(build, /manifest\.m03\.json/);
    assert.match(build, /serviceWorker\.ts/);
    assert.match(build, /manifest\.secure\.json/);
    assert.match(build, /secureWorker\.ts/);
    // one worker per build: the secure branch never bundles the fixture worker or content script
    const secureBlock = build.slice(build.indexOf('async function buildSecure'), build.indexOf('async function build()'));
    assert.equal(/serviceWorker\.ts|captureSelection|manifest\.m03/.test(secureBlock), false);
    assert.equal((secureBlock.match(/outfile: path\.join\(distDir, 'background\.js'\)/g) ?? []).length, 1);
  });
});

// ---------------------------------------------------------------------------
// In-memory harness: bundle the real worker source and run it against a fake chrome / fake fetch.
// ---------------------------------------------------------------------------

function makeWorker() {
  const out = buildSync({
    entryPoints: [path.join(ext, 'src', 'background', 'secureWorker.ts')],
    bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022', logLevel: 'silent',
  });
  const code = out.outputFiles[0].text;
  const state = { listener: undefined, calls: [], queue: [], panelBehavior: undefined, opened: [] };
  const chrome = {
    runtime: {
      id: EXT_ID,
      getURL: (p) => `${ORIGIN}/${String(p).replace(/^\//, '')}`,
      onMessage: { addListener: (fn) => { state.listener = fn; } },
    },
    sidePanel: { setPanelBehavior: (o) => { state.panelBehavior = o; return Promise.resolve(); }, open: (o) => { state.opened.push(o); return Promise.resolve(); } },
    action: { onClicked: { addListener: (fn) => { state.actionListener = fn; } } },
  };
  const fakeFetch = (url, init) => {
    state.calls.push({ url: String(url), init });
    const next = state.queue.shift();
    if (!next) return Promise.reject(new TypeError('no scripted response'));
    return typeof next === 'function' ? next(url, init) : Promise.resolve(next);
  };
  const sandbox = { chrome, fetch: fakeFetch, URL, AbortSignal, TextDecoder, TextEncoder, crypto: globalThis.crypto, console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  assert.equal(typeof state.listener, 'function', 'worker must register its onMessage listener');
  // Replies cross a vm realm boundary: normalise to plain outer-realm JSON. An explicit undefined sender is honoured.
  const send = (message, ...rest) =>
    new Promise((resolve) => {
      const sender = rest.length > 0 ? rest[0] : goodSender;
      const keep = state.listener(message, sender, (r) => resolve(stripDiag(r)));
      assert.equal(keep, true);
    });
  return { state, send };
}

const goodSender = Object.freeze({ id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 0 });

function jsonResponse(status, body, { url = `${ENDPOINT}/x`, type = 'application/json', raw } = {}) {
  const res = new Response(raw ?? JSON.stringify(body), { status, headers: { 'content-type': type } });
  Object.defineProperty(res, 'url', { value: url });
  return res;
}

const SCHEMA = 1;
const future = () => new Date(Date.now() + 3600e3).toISOString();
const pairOk = (over = {}) => jsonResponse(200, {
  schemaVersion: SCHEMA, principalId: 'prin.x', bearerToken: 'SECRET_BEARER_VALUE_123', pairedOrigin: ORIGIN, expiresAt: future(), ...over,
}, { url: `${ENDPOINT}/v1/pairing/complete` });
const status = (runId, lifecycleState = 'AWAITING_USER_APPROVAL') => jsonResponse(200, {
  schemaVersion: SCHEMA, runId, lifecycleState, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
}, { url: `${ENDPOINT}/v1/runs/${runId}` });
const decision = (runId, lifecycleState, duplicate = false) => jsonResponse(200, {
  schemaVersion: SCHEMA, runId, lifecycleState, updatedAt: new Date().toISOString(), duplicate,
}, { url: `${ENDPOINT}/v1/runs/${runId}/x` });

const PAIR = { type: 'PAIR', port: PORT, challengeId: 'chal.abc', code: 'CODE_0123456789' };

async function paired() {
  const w = makeWorker();
  w.state.queue.push(pairOk());
  const r = await w.send(PAIR);
  assert.deepEqual(r, { ok: true, type: 'PAIRED', port: PORT, expiresAt: r.expiresAt });
  w.state.calls.length = 0;
  return w;
}

describe('SW-036 secure worker sender contract', () => {
  it('registers the supported side-panel behavior without needing it to succeed', () => {
    const w = makeWorker();
    // SW-061: the panel is opened from action.onClicked so that executing the action grants activeTab for the clicked tab.
    assert.deepEqual(JSON.parse(JSON.stringify(w.state.panelBehavior)), { openPanelOnActionClick: false });
    w.state.actionListener({ id: 12, url: 'https://chatgpt.com/c/1' });
    w.state.actionListener({});
    assert.deepEqual(JSON.parse(JSON.stringify(w.state.opened)), [{ tabId: 12 }], 'opens the panel for exactly the clicked tab, and never without a tab id');
  });

  it('answers only this extension\'s own side panel top frame; everything else is SENDER_DENIED with no network', async () => {
    const w = makeWorker();
    const senders = [
      undefined,
      {},
      { id: 'b'.repeat(32), url: PANEL, origin: ORIGIN, frameId: 0 },
      { id: EXT_ID, url: 'https://chatgpt.com/c/1', origin: 'https://chatgpt.com', frameId: 0, tab: { id: 1 } }, // content-script-like
      { id: EXT_ID, url: `${PANEL}?x=1`, origin: ORIGIN, frameId: 0 },
      { id: EXT_ID, url: `${ORIGIN}/background.js`, origin: ORIGIN, frameId: 0 },
      { id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 3 }, // iframe
      { id: EXT_ID, url: PANEL, origin: 'https://evil.example', frameId: 0 },
      { id: EXT_ID, url: PANEL, frameId: 0 },
    ];
    for (const s of senders) {
      assert.deepEqual(await w.send({ type: 'DISCONNECT' }, s), { ok: false, code: 'SENDER_DENIED' }, JSON.stringify(s));
      assert.deepEqual(await w.send(PAIR, s), { ok: false, code: 'SENDER_DENIED' });
    }
    assert.equal(w.state.calls.length, 0);
  });
});

describe('SW-036 secure worker message contract (no network on invalid input)', () => {
  it('rejects malformed, unexpected-key, oversize and unsafe payloads before any fetch', async () => {
    const w = makeWorker();
    const long = (n) => 'a'.repeat(n);
    const bad = [
      null, 'PAIR', 42, [], [PAIR], {}, { type: 'NOPE' }, { type: 'toString' }, { type: 'constructor' },
      JSON.parse('{"type":"DISCONNECT","__proto__":{"x":1}}'),
      { ...PAIR, extra: 1 },
      { type: 'PAIR', port: PORT, challengeId: 'chal.abc' },
      { ...PAIR, port: '41234' }, { ...PAIR, port: 0 }, { ...PAIR, port: 65536 }, { ...PAIR, port: 1.5 }, { ...PAIR, port: -1 }, { ...PAIR, port: NaN },
      { ...PAIR, challengeId: '' }, { ...PAIR, challengeId: 'a/b' }, { ...PAIR, challengeId: '../x' }, { ...PAIR, challengeId: long(129) },
      { ...PAIR, code: '' }, { ...PAIR, code: 'has space' }, { ...PAIR, code: long(129) },
      { type: 'GET_STATUS' }, { type: 'GET_STATUS', runId: '' }, { type: 'GET_STATUS', runId: 'run/../x' }, { type: 'GET_STATUS', runId: long(129) },
      { type: 'GET_STATUS', runId: 'run.1', port: 5 }, { type: 'GET_STATUS', runId: 'run.1', endpoint: 'http://evil' },
      { type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1' },
      { type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: long(129) },
      { type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'x', approved: true },
      { type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'x', userGesture: true },
      { type: 'CANCEL', runId: 'run.1', reason: '' }, { type: 'CANCEL', runId: 'run.1', reason: '   ' },
      { type: 'CANCEL', runId: 'run.1', reason: long(129) }, { type: 'CANCEL', runId: 'run.1', reason: 'bad\u0000char' },
      { type: 'CANCEL', runId: 'run.1', reason: 5 }, { type: 'DISCONNECT', extra: true },
    ];
    for (const m of bad) assert.deepEqual(await w.send(m), { ok: false, code: badCode(m) }, JSON.stringify(m)?.slice(0, 80));
    assert.equal(w.state.calls.length, 0);
  });

  it('refuses status, approve and cancel before pairing without touching the network', async () => {
    const w = makeWorker();
    for (const m of [
      { type: 'GET_STATUS', runId: 'run.1' },
      { type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'code' },
      { type: 'CANCEL', runId: 'run.1', reason: 'no' },
    ]) assert.deepEqual(await w.send(m), { ok: false, code: 'NOT_PAIRED' });
    assert.equal(w.state.calls.length, 0);
  });
});

describe('SW-036 secure worker daemon-response contract', () => {
  it('pairs to exactly the pinned endpoint with no bearer, no credentials and no redirect, and never reveals the bearer', async () => {
    const w = makeWorker();
    w.state.queue.push(pairOk());
    const r = await w.send(PAIR);
    assert.equal(r.ok, true);
    assert.equal(JSON.stringify(r).includes('SECRET_BEARER_VALUE_123'), false);
    const c = w.state.calls[0];
    assert.equal(c.url, `${ENDPOINT}/v1/pairing/complete`);
    assert.equal(c.init.method, 'POST');
    assert.equal(c.init.redirect, 'error');
    assert.equal(c.init.credentials, 'omit');
    assert.equal(Object.keys(c.init.headers).some((h) => h.toLowerCase() === 'authorization'), false);
    assert.deepEqual(JSON.parse(c.init.body), { schemaVersion: 1, challengeId: 'chal.abc', code: 'CODE_0123456789' });
  });

  it('sends the bearer only to the pinned endpoint and reports status, approval and cancellation faithfully', async () => {
    const w = await paired();

    w.state.queue.push(status('run.1'));
    const s = await w.send({ type: 'GET_STATUS', runId: 'run.1' });
    assert.equal(s.ok, true);
    assert.equal(s.lifecycleState, 'AWAITING_USER_APPROVAL');
    // SW-037: status is a JSON POST so Chromium attaches the browser-generated extension Origin
    assert.equal(w.state.calls[0].url, `${ENDPOINT}/v1/runs/run.1/status`);
    assert.equal(w.state.calls[0].init.method, 'POST');
    assert.deepEqual(JSON.parse(w.state.calls[0].init.body), { schemaVersion: 1 });
    assert.equal(w.state.calls[0].init.headers['content-type'], 'application/json');
    assert.equal(w.state.calls[0].init.headers.authorization, 'Bearer SECRET_BEARER_VALUE_123');
    assert.equal(w.state.calls[0].init.redirect, 'error');
    assert.equal(Object.keys(w.state.calls[0].init.headers).some((h) => h.toLowerCase() === 'origin'), false, 'the worker never sets Origin itself');

    w.state.queue.push(decision('run.1', 'QUEUED'));
    const a = await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'CODE_ABC' });
    assert.deepEqual([a.ok, a.type, a.lifecycleState, a.duplicate], [true, 'DECISION', 'QUEUED', false]);
    assert.equal(w.state.calls[1].url, `${ENDPOINT}/v1/runs/run.1/approve`);
    assert.deepEqual(JSON.parse(w.state.calls[1].init.body), { schemaVersion: 1, approvalId: 'appr.1', approvalCode: 'CODE_ABC' });
    assert.equal(JSON.stringify(a).includes('CODE_ABC'), false, 'proof is never echoed');

    w.state.queue.push(decision('run.1', 'CANCELLED'));
    const c = await w.send({ type: 'CANCEL', runId: 'run.1', reason: '  changed my mind  ' });
    assert.deepEqual([c.ok, c.lifecycleState], [true, 'CANCELLED']);
    assert.equal(w.state.calls[2].url, `${ENDPOINT}/v1/runs/run.1/cancel`);
    assert.deepEqual(JSON.parse(w.state.calls[2].init.body), { schemaVersion: 1, reason: 'changed my mind' });

    // every authenticated call used the single pinned origin and no other host
    assert.ok(w.state.calls.every((x) => x.url.startsWith(`${ENDPOINT}/`)));
  });

  it('DISCONNECT and a failed re-pair both erase the bearer so it can never follow the user to another endpoint', async () => {
    const w = await paired();
    assert.deepEqual(await w.send({ type: 'DISCONNECT' }), { ok: true, type: 'DISCONNECTED' });
    assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'NOT_PAIRED' });

    const w2 = await paired();
    w2.state.queue.push(jsonResponse(403, { error: { code: 'PAIRING_DENIED' } }, { url: 'http://127.0.0.1:41999/v1/pairing/complete' }));
    assert.deepEqual(await w2.send({ ...PAIR, port: 41999 }), { ok: false, code: 'PAIRING_DENIED' });
    assert.equal(w2.state.calls[0].url, 'http://127.0.0.1:41999/v1/pairing/complete');
    assert.equal(Object.keys(w2.state.calls[0].init.headers).some((h) => h.toLowerCase() === 'authorization'), false);
    assert.deepEqual(await w2.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'NOT_PAIRED' });
  });

  it('refuses a pairing response that is malformed, from the wrong origin, expired, extra-keyed or oversize', async () => {
    const cases = [
      pairOk({ pairedOrigin: `chrome-extension://${'b'.repeat(32)}` }),
      pairOk({ expiresAt: new Date(Date.now() - 1000).toISOString() }),
      pairOk({ bearerToken: 'has space' }),
      pairOk({ extra: 'x' }),
      jsonResponse(200, null, { raw: '{not json', url: `${ENDPOINT}/v1/pairing/complete` }),
      jsonResponse(200, null, { raw: JSON.stringify({ pad: 'x'.repeat(70000) }), url: `${ENDPOINT}/v1/pairing/complete` }),
      jsonResponse(200, {}, { type: 'text/html', url: `${ENDPOINT}/v1/pairing/complete` }),
      jsonResponse(200, {}, { url: 'http://127.0.0.1:41235/v1/pairing/complete' }), // final URL is not the pinned endpoint
    ];
    for (const res of cases) {
      const w = makeWorker();
      w.state.queue.push(res);
      assert.deepEqual(await w.send(PAIR), { ok: false, code: 'UNEXPECTED_RESPONSE' });
      assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'NOT_PAIRED' });
    }
  });

  it('refuses a status or decision that names another run or the wrong resulting state', async () => {
    const w = await paired();
    w.state.queue.push(status('run.OTHER'));
    assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'UNEXPECTED_RESPONSE' });
    w.state.queue.push(decision('run.1', 'CANCELLED'));
    assert.deepEqual(await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' }), { ok: false, code: 'UNEXPECTED_RESPONSE' });
    w.state.queue.push(decision('run.1', 'QUEUED'));
    assert.deepEqual(await w.send({ type: 'CANCEL', runId: 'run.1', reason: 'r' }), { ok: false, code: 'UNEXPECTED_RESPONSE' });
  });

  it('sanitizes daemon errors: only allowlisted codes or status-derived codes reach the panel, never daemon text', async () => {
    const w = await paired();
    const cases = [
      [403, { error: { code: 'APPROVAL_DENIED', detail: 'LEAK_DETAIL' } }, 'APPROVAL_DENIED'],
      [403, { error: { code: 'GRANT_DENIED' } }, 'GRANT_DENIED'],
      [409, { error: { code: 'STATE_CONFLICT' } }, 'STATE_CONFLICT'],
      [404, { error: { code: 'NOT_FOUND' } }, 'NOT_FOUND'],
      [403, { error: { code: '<script>alert(1)</script>' } }, 'DENIED'],
      [500, { stack: 'at secret/path.js:1' }, 'SERVER_ERROR'],
      [400, 'plain', 'VALIDATION_FAILED'],
    ];
    for (const [st, body, code] of cases) {
      w.state.queue.push(jsonResponse(st, body, { url: `${ENDPOINT}/v1/runs/run.1/approve` }));
      const r = await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' });
      assert.deepEqual(r, { ok: false, code });
      assert.equal(JSON.stringify(r).includes('LEAK'), false);
    }
  });

  it('classifies network failures; a rejected bearer ends the session, an origin refusal fails only that request', async () => {
    const w = await paired();
    w.state.queue.push(() => Promise.reject(new TypeError('Failed to fetch')));
    assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'DAEMON_UNREACHABLE' });
    w.state.queue.push(() => Promise.reject(Object.assign(new Error('t'), { name: 'TimeoutError' })));
    assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'DAEMON_TIMEOUT' });
    // network failure alone keeps the session
    w.state.queue.push(status('run.1'));
    assert.equal((await w.send({ type: 'GET_STATUS', runId: 'run.1' })).ok, true);

    w.state.queue.push(jsonResponse(401, { error: { code: 'UNAUTHENTICATED' } }, { url: `${ENDPOINT}/v1/runs/run.1` }));
    assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'UNAUTHENTICATED' });
    assert.deepEqual(await w.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'NOT_PAIRED' });

    const w2 = await paired();
    w2.state.queue.push(jsonResponse(403, { error: { code: 'ORIGIN_DENIED' } }, { url: `${ENDPOINT}/v1/runs/run.1` }));
    assert.deepEqual(await w2.send({ type: 'GET_STATUS', runId: 'run.1' }), { ok: false, code: 'ORIGIN_DENIED' });
    w2.state.queue.push(status('run.1'));
    assert.equal((await w2.send({ type: 'GET_STATUS', runId: 'run.1' })).ok, true, 'session kept after an origin refusal');
  });

  it('serialises pairing and decisions (second concurrent mutation is BUSY) and never retries a mutation', async () => {
    const w = await paired();
    let release;
    w.state.queue.push(() => new Promise((resolve) => { release = () => resolve(decision('run.1', 'QUEUED')); }));
    const first = w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' });
    const second = await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' });
    const third = await w.send({ type: 'CANCEL', runId: 'run.1', reason: 'r' });
    assert.deepEqual(second, { ok: false, code: 'BUSY' });
    assert.deepEqual(third, { ok: false, code: 'BUSY' });
    release();
    assert.equal((await first).ok, true);
    assert.equal(w.state.calls.length, 1, 'exactly one request was sent');

    // a failed mutation is reported once, not re-sent
    w.state.queue.push(() => Promise.reject(new TypeError('Failed to fetch')));
    assert.deepEqual(await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' }), { ok: false, code: 'DAEMON_UNREACHABLE' });
    assert.equal(w.state.calls.length, 2);
  });
});

describe('SW-054 secure worker PREPARE and accepted-cancel contract', () => {
  const prepOk = (requestId, runId = 'run.p1', duplicate = false) => jsonResponse(202, {
    schemaVersion: SCHEMA, requestId, runId, lifecycleState: 'AWAITING_USER_APPROVAL', duplicate, createdAt: new Date().toISOString(),
  }, { url: `${ENDPOINT}/v1/runs/prepare` });
  const echoRequestId = (runId, duplicate) => (url, init) => Promise.resolve(prepOk(JSON.parse(init.body).requestId, runId, duplicate));
  const PREP = { type: 'PREPARE', projectId: 'project.a', pluginId: 'plugin.b', operationId: 'op.c', prompt: 'line one\r\n```js\nconsole.log("héllo 世界 🚀");\n```\n' };

  it('sends exactly one typed prepare request with the bearer, fresh ids and the exact prompt, and never echoes the prompt', async () => {
    const w = await paired();
    w.state.queue.push(echoRequestId('run.p1', false));
    const r = await w.send(PREP);
    assert.deepEqual([r.ok, r.type, r.runId, r.lifecycleState, r.duplicate], [true, 'PREPARED', 'run.p1', 'AWAITING_USER_APPROVAL', false]);
    assert.equal(JSON.stringify(r).includes('console.log'), false, 'the prompt is never returned to the panel');
    const c = w.state.calls[0];
    assert.equal(c.url, `${ENDPOINT}/v1/runs/prepare`);
    assert.equal(c.init.method, 'POST');
    assert.equal(c.init.headers.authorization, 'Bearer SECRET_BEARER_VALUE_123');
    assert.equal(c.init.redirect, 'error');
    const body = JSON.parse(c.init.body);
    assert.deepEqual(Object.keys(body).sort(), ['idempotencyKey', 'operationId', 'params', 'pluginId', 'projectId', 'requestId', 'requestedAt', 'requiresUserApproval', 'schemaVersion']);
    assert.deepEqual(body.params, { prompt: PREP.prompt }, 'byte-exact: line breaks, fences and Unicode untouched');
    assert.equal(body.requiresUserApproval, true);
    assert.match(body.requestId, /^req\./);
    assert.match(body.idempotencyKey, /^idem\./);
    // no executable, argument, environment, identity or effect field can be supplied through the worker
    for (const forbidden of ['executable', 'args', 'argv', 'env', 'environment', 'cwd', 'sandbox', 'identity', 'effectClass', 'command', 'timeoutMs']) assert.equal(forbidden in body, false, forbidden);
    // two prepares never share request or idempotency ids
    w.state.queue.push(echoRequestId('run.p2', false));
    await w.send(PREP);
    const b2 = JSON.parse(w.state.calls[1].init.body);
    assert.notEqual(b2.requestId, body.requestId);
    assert.notEqual(b2.idempotencyKey, body.idempotencyKey);
  });

  it('rejects malformed prepare messages before any network access', async () => {
    const w = await paired();
    const long = (n) => 'x'.repeat(n);
    for (const bad of [
      { ...PREP, extra: 1 }, { ...PREP, projectId: '' }, { ...PREP, projectId: 'a/b' }, { ...PREP, pluginId: '../x' }, { ...PREP, operationId: long(129) },
      { ...PREP, prompt: '' }, { ...PREP, prompt: ' \n\t ' }, { ...PREP, prompt: 42 }, { ...PREP, prompt: 'a\ud800b' }, { ...PREP, prompt: 'a\udc00b' },
      { ...PREP, prompt: long(32769) }, { ...PREP, prompt: '世'.repeat(10923) },
      { type: 'PREPARE', projectId: 'project.a', pluginId: 'plugin.b', operationId: 'op.c' },
      { ...PREP, executable: 'cmd.exe' }, { ...PREP, args: ['/c'] },
    ]) assert.deepEqual(await w.send(bad), { ok: false, code: badCode(bad) }, JSON.stringify(bad).slice(0, 80));
    assert.equal(w.state.calls.length, 0);
    // the exact 32768-byte boundary is passed on to the daemon, which applies the per-operation ceiling
    const edge = '世'.repeat(10922) + 'é';
    assert.equal(new TextEncoder().encode(edge).length, 32768);
    w.state.queue.push(echoRequestId('run.p3', false));
    assert.equal((await w.send({ ...PREP, prompt: edge })).ok, true);
  });

  it('maps daemon refusals to allowlisted codes and distrusts a mismatched response', async () => {
    const w = await paired();
    const err = (status, code) => jsonResponse(status, { error: { code } }, { url: `${ENDPOINT}/v1/runs/prepare` });
    w.state.queue.push(err(403, 'GRANT_DENIED'));
    assert.deepEqual(await w.send(PREP), { ok: false, code: 'GRANT_DENIED' });
    w.state.queue.push(err(400, 'VALIDATION_FAILED'));
    assert.deepEqual(await w.send(PREP), { ok: false, code: 'VALIDATION_FAILED' });
    w.state.queue.push(err(413, 'PAYLOAD_TOO_LARGE'));
    assert.deepEqual(await w.send(PREP), { ok: false, code: 'PAYLOAD_TOO_LARGE' });
    w.state.queue.push(prepOk('req.someone-elses-request-id'));
    assert.deepEqual(await w.send(PREP), { ok: false, code: 'UNEXPECTED_RESPONSE' });
    const unpaired = makeWorker();
    assert.deepEqual(await unpaired.send(PREP), { ok: false, code: 'NOT_PAIRED' });
    assert.equal(unpaired.state.calls.length, 0);
  });

  it('accepts a 202 CANCEL_REQUESTED only for cancel, and only for the same run', async () => {
    const w = await paired();
    const accepted = (runId) => jsonResponse(202, { schemaVersion: SCHEMA, runId, lifecycleState: 'CANCEL_REQUESTED', updatedAt: new Date().toISOString() }, { url: `${ENDPOINT}/v1/runs/${runId}/cancel` });
    w.state.queue.push(accepted('run.1'));
    const c = await w.send({ type: 'CANCEL', runId: 'run.1', reason: 'user stop' });
    assert.deepEqual([c.ok, c.type, c.runId, c.lifecycleState], [true, 'CANCEL_ACCEPTED', 'run.1', 'CANCEL_REQUESTED']);
    w.state.queue.push(accepted('run.OTHER'));
    assert.deepEqual(await w.send({ type: 'CANCEL', runId: 'run.1', reason: 'user stop' }), { ok: false, code: 'UNEXPECTED_RESPONSE' });
    w.state.queue.push(accepted('run.1'));
    assert.deepEqual(await w.send({ type: 'APPROVE', runId: 'run.1', approvalId: 'appr.1', approvalCode: 'c' }), { ok: false, code: 'UNEXPECTED_RESPONSE' }, 'a 202 is never an approval');
  });
});
