import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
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
 * SW-055 contract tests for the secure extension's selected-text departure logic (worker side), run against the REAL worker source bundled
 * into a vm with a FAKE chrome.tabs / chrome.scripting / fetch boundary and a controllable clock. This is V2 evidence: it covers what a real
 * browser cannot easily force (TTL expiry, malformed injection results, lost replies). The real Chromium behaviour is in
 * tests/vertical/b04-secure-departure.probe.mjs. Nothing here proves compatibility with chatgpt.com.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ext = path.join(ROOT, 'apps', 'extension');
const read = (...p) => fs.readFileSync(path.join(ext, ...p), 'utf8');
const EXT_ID = 'p'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const PANEL = `${ORIGIN}/sidepanel/index.html`;
const PORT = 41555;
const ENDPOINT = `http://127.0.0.1:${PORT}`;
const TEST_ORIGIN = 'http://127.0.0.1:5001';
const sha = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
const goodSender = Object.freeze({ id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 0 });

function makeWorker({ origins } = {}) {
  const out = buildSync({
    entryPoints: [path.join(ext, 'src', 'background', 'secureWorker.ts')], bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022', logLevel: 'silent',
    define: origins ? { __CAPTURE_ORIGINS__: JSON.stringify(origins) } : {},
  });
  const state = { listener: undefined, calls: [], queue: [], tabs: new Map(), scriptQueue: [], injected: [], now: Date.now() };
  class FakeDate extends Date { static now() { return state.now; } }
  const chrome = {
    runtime: { id: EXT_ID, getURL: (p) => `${ORIGIN}/${String(p).replace(/^\//, '')}`, onMessage: { addListener: (fn) => { state.listener = fn; } } },
    sidePanel: { setPanelBehavior: () => Promise.resolve() },
    tabs: { get: async (id) => { const t = state.tabs.get(id); if (!t) throw new Error('No tab with id'); return { ...t }; } },
    scripting: { executeScript: async (inj) => { state.injected.push(inj); const next = state.scriptQueue.shift(); if (next instanceof Error) throw next; if (next === undefined) throw new Error('no scripted injection'); return next; } },
  };
  const fakeFetch = (url, init) => { state.calls.push({ url: String(url), init }); const next = state.queue.shift(); if (!next) return Promise.reject(new TypeError('no scripted response')); return typeof next === 'function' ? next(url, init) : Promise.resolve(next); };
  const sandbox = { chrome, fetch: fakeFetch, URL, AbortSignal, TextDecoder, TextEncoder, crypto: globalThis.crypto, Date: FakeDate, console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout };
  vm.createContext(sandbox);
  vm.runInContext(out.outputFiles[0].text, sandbox);
  const send = (message, ...rest) => new Promise((resolve) => {
    const sender = rest.length > 0 ? rest[0] : goodSender;
    assert.equal(state.listener(message, sender, (r) => resolve(stripDiag(r))), true);
  });
  return { state, send };
}

const jsonResponse = (status, body, url) => { const res = new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }); Object.defineProperty(res, 'url', { value: url }); return res; };
const pairOk = () => jsonResponse(200, { schemaVersion: 1, principalId: 'prin.x', bearerToken: 'SECRET_BEARER_VALUE_123', pairedOrigin: ORIGIN, expiresAt: new Date(Date.now() + 3600e3).toISOString() }, `${ENDPOINT}/v1/pairing/complete`);
const prepOk = (requestId) => jsonResponse(202, { schemaVersion: 1, requestId, runId: 'run.cap1', lifecycleState: 'AWAITING_USER_APPROVAL', duplicate: false, createdAt: new Date().toISOString() }, `${ENDPOINT}/v1/runs/prepare`);

const TAB = { id: 7, windowId: 3, active: true, url: `${TEST_ORIGIN}/a` };
const page = (over = {}) => [{ frameId: 0, documentId: 'DOC-1', result: { ok: true, text: 'text', href: TAB.url, origin: TEST_ORIGIN, nonce: 'N-1', isTop: true, ...over.result }, ...over.frame }];
const TEXT = '  leading\r\nand trailing  \n```\ncode\n```\n\u00e9\u4e16\ud83d\ude80  ';

async function capturedWorker(over = {}) {
  const w = makeWorker({ origins: ['https://chatgpt.com', TEST_ORIGIN] });
  w.state.tabs.set(7, { ...TAB });
  w.state.scriptQueue.push(page({ result: { text: TEXT } }));
  const r = await w.send({ type: 'CAPTURE', tabId: 7, userActivation: true });
  assert.equal(r.ok, true, JSON.stringify(r));
  void over;
  return { w, view: r.view };
}
async function pairedCaptured() {
  const c = await capturedWorker();
  c.w.state.queue.push(pairOk());
  assert.equal((await c.w.send({ type: 'PAIR', port: PORT, challengeId: 'chal.abc', code: 'CODE_0123456789' })).ok, true);
  c.w.state.calls.length = 0;
  return c;
}
const dispatchMsg = (view, over = {}) => ({ type: 'DISPATCH', captureId: view.captureId, projectId: 'project.a', pluginId: 'plugin.b', operationId: 'op.c', ...over });
const prepareCalls = (w) => w.state.calls.filter((c) => c.url.endsWith('/v1/runs/prepare'));

describe('SW-055 secure worker CAPTURE contract', () => {
  it('requires a user-action flag, an allowlisted origin and an ACTIVE tab; the production allowlist is exactly https://chatgpt.com', async () => {
    const prod = makeWorker(); // no define: production default
    prod.state.tabs.set(7, { ...TAB });
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 7, userActivation: false }), { ok: false, code: 'NO_USER_ACTION' });
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 7, userActivation: true }), { ok: false, code: 'ORIGIN_NOT_ALLOWED' }, 'a local fixture origin is NOT allowed in a production build');
    for (const url of ['https://chatgpt.com.evil.example/c/1', 'http://chatgpt.com/c/1', 'https://chat.openai.com/', 'https://evil.example/https://chatgpt.com/', 'chrome-extension://abc/p.html', 'file:///C:/x.html', 'https://user:pw@chatgpt.com/c/1']) {
      prod.state.tabs.set(8, { id: 8, windowId: 3, active: true, url });
      assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 8, userActivation: true }), { ok: false, code: 'ORIGIN_NOT_ALLOWED' }, String(url));
    }
    // SW-061 regression: with no activeTab/host grant Chrome withholds tab.url (undefined) for https://chatgpt.com. That is its own refusal, not a
    // foreign origin, and it still fails closed: nothing is injected.
    prod.state.tabs.set(8, { id: 8, windowId: 3, active: true });
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 8, userActivation: true }), { ok: false, code: 'TAB_ACCESS_NOT_GRANTED' });
    assert.equal(prod.state.injected.length, 0, 'nothing was injected into a non-allowlisted tab');
    // SW-061 regression: the exact observed production shape (a granted tab on https://chatgpt.com/c/<id>) is accepted by the PRODUCTION allowlist.
    prod.state.tabs.set(11, { id: 11, windowId: 3, active: true, url: 'https://chatgpt.com/c/6720a1b2-0000-4000-8000-123456789abc' });
    prod.state.scriptQueue.push([{ frameId: 0, documentId: 'DOC-P', result: { ok: true, text: 'selected message', href: 'https://chatgpt.com/c/6720a1b2-0000-4000-8000-123456789abc', origin: 'https://chatgpt.com', nonce: 'N-P', isTop: true } }]);
    const okProd = await prod.send({ type: 'CAPTURE', tabId: 11, userActivation: true });
    assert.equal(okProd.ok, true, JSON.stringify(okProd));
    assert.equal(okProd.view.source, 'https://chatgpt.com/c/6720a1b2-0000-4000-8000-123456789abc');
    assert.equal(prod.state.injected.length, 1); assert.equal(prod.state.injected[0].target.allFrames, false);
    // an unauthorized frame still cannot be captured even on the allowed origin
    prod.state.tabs.set(12, { id: 12, windowId: 3, active: true, url: 'https://chatgpt.com/c/2' });
    prod.state.scriptQueue.push([{ frameId: 5, documentId: 'DOC-F', result: { ok: true, text: 'x', href: 'https://chatgpt.com/c/2', origin: 'https://chatgpt.com', nonce: 'N', isTop: false } }]);
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 12, userActivation: true }), { ok: false, code: 'CAPTURE_NOT_PERMITTED' });
    prod.state.tabs.set(9, { id: 9, windowId: 3, active: false, url: 'https://chatgpt.com/c/1' });
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 9, userActivation: true }), { ok: false, code: 'TAB_NOT_ACTIVE' });
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 404, userActivation: true }), { ok: false, code: 'TAB_UNAVAILABLE' });
    // a missing activeTab/host grant makes executeScript reject: fail closed
    prod.state.tabs.set(10, { id: 10, windowId: 3, active: true, url: 'https://chatgpt.com/c/1' });
    prod.state.scriptQueue.push(new Error('Cannot access contents of the page. Extension manifest must request permission'));
    assert.deepEqual(await prod.send({ type: 'CAPTURE', tabId: 10, userActivation: true }), { ok: false, code: 'CAPTURE_NOT_PERMITTED' });
    const t = makeWorker({ origins: ['https://chatgpt.com', TEST_ORIGIN] }); // the test build adds exactly one more exact origin
    t.state.tabs.set(7, { ...TAB }); t.state.scriptQueue.push(page());
    assert.equal((await t.send({ type: 'CAPTURE', tabId: 7, userActivation: true })).ok, true);
  });

  it('holds an immutable snapshot with exact bytes (no trim, no newline change), a SHA-256, honest fidelity and attestation labels', async () => {
    const { w, view } = await capturedWorker();
    assert.equal(view.text, TEXT);
    assert.equal(view.sha256, sha(TEXT)); assert.equal(view.bytes, Buffer.byteLength(TEXT, 'utf8'));
    assert.equal(view.source, TAB.url); assert.equal(view.state, 'CAPTURED');
    assert.equal(view.fidelity, 'CAPTURED_RENDERED_TEXT'); assert.equal(view.attestation, 'USER_ATTESTED_ONLY');
    assert.ok(view.warnings.some((x) => x.startsWith('RENDERED_TEXT_NOT_SOURCE_MARKDOWN')) && view.warnings.some((x) => x.startsWith('USER_ATTESTED_ONLY')));
    const again = await w.send({ type: 'GET_CAPTURE' });
    assert.deepEqual(again.view, view, 'preview is a read of the same held snapshot');
    assert.equal(w.state.calls.length, 0, 'capturing and previewing make no daemon request');
    assert.deepEqual(JSON.parse(JSON.stringify(w.state.injected[0].target)), { tabId: 7, allFrames: false }); assert.equal(w.state.injected[0].world, 'ISOLATED');
  });

  it('refuses malformed or contradictory page results and maps page refusal codes; oversize is refused by BYTES', async () => {
    const w = makeWorker({ origins: ['https://chatgpt.com', TEST_ORIGIN] });
    w.state.tabs.set(7, { ...TAB });
    const cap = () => w.send({ type: 'CAPTURE', tabId: 7, userActivation: true });
    for (const [label, script, code] of [
      ['two results (more frames)', [...page(), ...page()], 'CAPTURE_NOT_PERMITTED'],
      ['non-top frame result', page({ frame: { frameId: 4 } }), 'CAPTURE_NOT_PERMITTED'],
      ['missing documentId', [{ frameId: 0, result: page()[0].result }], 'CAPTURE_NOT_PERMITTED'],
      ['href differs from the tab url', page({ result: { href: `${TEST_ORIGIN}/other` } }), 'DOCUMENT_CHANGED'],
      ['isTop false', page({ result: { isTop: false } }), 'DOCUMENT_CHANGED'],
      ['empty selection', page({ result: { ok: false, code: 'EMPTY_SELECTION' } }), 'EMPTY_SELECTION'],
      ['editable', page({ result: { ok: false, code: 'EDITABLE_SELECTION' } }), 'EDITABLE_SELECTION'],
      ['hidden', page({ result: { ok: false, code: 'HIDDEN_SELECTION' } }), 'HIDDEN_SELECTION'],
      ['ambiguous', page({ result: { ok: false, code: 'AMBIGUOUS_SELECTION' } }), 'AMBIGUOUS_SELECTION'],
      ['unknown page code', page({ result: { ok: false, code: 'SOMETHING_ELSE' } }), 'CAPTURE_NOT_PERMITTED'],
      ['32769 bytes of 3-byte characters (fewer code units than bytes)', page({ result: { text: '\u4e16'.repeat(10923) } }), 'SELECTION_TOO_LARGE'],
    ]) {
      w.state.scriptQueue.push(script);
      assert.deepEqual(await cap(), { ok: false, code }, label);
      assert.equal((await w.send({ type: 'GET_CAPTURE' })).type, 'NO_CAPTURE_HELD', label + ': nothing is held after a refusal');
    }
    w.state.scriptQueue.push(page({ result: { text: '\u4e16'.repeat(10922) + '\u00e9' } })); // exactly 32768 bytes
    assert.equal((await cap()).ok, true);
  });

  it('a new capture attempt discards the previous snapshot, even when the new attempt is refused', async () => {
    const { w, view } = await capturedWorker();
    w.state.scriptQueue.push(page({ result: { ok: false, code: 'EMPTY_SELECTION' } }));
    assert.equal((await w.send({ type: 'CAPTURE', tabId: 7, userActivation: true })).code, 'EMPTY_SELECTION');
    assert.deepEqual(await w.send(dispatchMsg(view)), { ok: false, code: 'NO_CAPTURE' });
  });
});

describe('SW-055 secure worker DISPATCH revalidation contract', () => {
  it('dispatches exactly the held snapshot text once: one prepare request, exact bytes, bearer, no replay, and the panel cannot supply text', async () => {
    const { w, view } = await pairedCaptured();
    w.state.scriptQueue.push(page({ result: { text: TEXT } }));
    w.state.queue.push((url, init) => Promise.resolve(prepOk(JSON.parse(init.body).requestId)));
    const r = await w.send(dispatchMsg(view));
    assert.deepEqual([r.ok, r.type, r.runId, r.lifecycleState, r.captureSha256], [true, 'PREPARED', 'run.cap1', 'AWAITING_USER_APPROVAL', sha(TEXT)]);
    const calls = prepareCalls(w);
    assert.equal(calls.length, 1);
    const body = JSON.parse(calls[0].init.body);
    assert.equal(body.params.prompt, TEXT, 'the exact captured bytes, never trimmed or rewritten');
    assert.equal(calls[0].init.headers.authorization, 'Bearer SECRET_BEARER_VALUE_123');
    assert.equal(JSON.stringify(r).includes('SECRET_BEARER_VALUE_123'), false);
    assert.deepEqual(await w.send(dispatchMsg(view)), { ok: false, code: 'ALREADY_DISPATCHED' });
    assert.equal(prepareCalls(w).length, 1, 'a second dispatch sent nothing');
    assert.equal((await w.send({ type: 'GET_CAPTURE' })).view.state, 'DISPATCHED');
    for (const bad of [{ ...dispatchMsg(view), text: 'replacement' }, { ...dispatchMsg(view), prompt: 'replacement' }, { type: 'DISPATCH', captureId: view.captureId }, { ...dispatchMsg(view), captureId: '../x' }]) {
      assert.deepEqual(await w.send(bad), { ok: false, code: badCode(bad) });
    }
  });

  it('every change since capture refuses BEFORE any network request: tab, window, URL, document, nonce, selection, injection failure, unknown/foreign capture id', async () => {
    const cases = [
      ['tab no longer active (user switched tab)', (w) => { w.state.tabs.set(7, { ...TAB, active: false }); }, null, 'TAB_CHANGED'],
      ['tab gone', (w) => { w.state.tabs.delete(7); }, null, 'TAB_UNAVAILABLE'],
      ['moved to another window', (w) => { w.state.tabs.set(7, { ...TAB, windowId: 99 }); }, page({ result: { text: TEXT } }), 'TAB_CHANGED'],
      ['URL changed in place', (w) => { w.state.tabs.set(7, { ...TAB, url: `${TEST_ORIGIN}/a?moved=1` }); }, page({ result: { text: TEXT, href: `${TEST_ORIGIN}/a?moved=1` } }), 'TAB_CHANGED'],
      ['navigated to a non-allowlisted origin', (w) => { w.state.tabs.set(7, { ...TAB, url: 'https://evil.example/' }); }, null, 'ORIGIN_NOT_ALLOWED'],
      ['same URL but a new document (documentId)', () => {}, page({ result: { text: TEXT }, frame: { documentId: 'DOC-2' } }), 'DOCUMENT_CHANGED'],
      ['same documentId but a new nonce', () => {}, page({ result: { text: TEXT, nonce: 'N-2' } }), 'DOCUMENT_CHANGED'],
      ['selection text changed', () => {}, page({ result: { text: TEXT + 'x' } }), 'SELECTION_CHANGED'],
      ['selection cleared', () => {}, page({ result: { ok: false, code: 'EMPTY_SELECTION' } }), 'SELECTION_CHANGED'],
      ['injection no longer permitted', () => {}, new Error('permission'), 'CAPTURE_NOT_PERMITTED'],
    ];
    for (const [label, mutate, script, code] of cases) {
      const { w, view } = await pairedCaptured();
      mutate(w);
      if (script !== null) w.state.scriptQueue.push(script);
      assert.deepEqual(await w.send(dispatchMsg(view)), { ok: false, code }, label);
      assert.equal(prepareCalls(w).length, 0, label + ': no daemon request, so no durable intent');
    }
    const { w, view } = await pairedCaptured();
    assert.deepEqual(await w.send(dispatchMsg(view, { captureId: 'cap.somebody-else' })), { ok: false, code: 'NO_CAPTURE' });
    const unpaired = await capturedWorker();
    assert.deepEqual(await unpaired.w.send(dispatchMsg(unpaired.view)), { ok: false, code: 'NOT_PAIRED' });
    assert.equal(unpaired.w.state.injected.length, 1, 'an unpaired dispatch does not even re-inject');
  });

  it('a capture expires after its TTL and a restarted worker holds nothing', async () => {
    const { w, view } = await pairedCaptured();
    w.state.now += 119_000;
    assert.equal((await w.send({ type: 'GET_CAPTURE' })).type, 'CAPTURED');
    w.state.now += 2_000;
    assert.equal((await w.send({ type: 'GET_CAPTURE' })).type, 'NO_CAPTURE_HELD');
    assert.deepEqual(await w.send(dispatchMsg(view)), { ok: false, code: 'NO_CAPTURE' });
    const { w: w2, view: v2 } = await pairedCaptured();
    w2.state.now += 121_000;
    assert.deepEqual(await w2.send(dispatchMsg(v2)), { ok: false, code: 'CAPTURE_EXPIRED' });
    assert.equal(prepareCalls(w2).length, 0);
    const fresh = makeWorker({ origins: ['https://chatgpt.com', TEST_ORIGIN] }); // a new worker instance is what a restart is
    assert.equal((await fresh.send({ type: 'GET_CAPTURE' })).type, 'NO_CAPTURE_HELD');
  });

  it('consumes the capture BEFORE the network call: a lost reply or a daemon refusal can never become a second intent', async () => {
    const { w, view } = await pairedCaptured();
    w.state.scriptQueue.push(page({ result: { text: TEXT } }));
    w.state.queue.push(() => Promise.reject(new TypeError('Failed to fetch')));
    assert.deepEqual(await w.send(dispatchMsg(view)), { ok: false, code: 'DAEMON_UNREACHABLE' });
    assert.deepEqual(await w.send(dispatchMsg(view)), { ok: false, code: 'ALREADY_DISPATCHED' });
    assert.equal(prepareCalls(w).length, 1, 'exactly one attempt; a fresh capture is required to try again');
    const d = await pairedCaptured();
    d.w.state.scriptQueue.push(page({ result: { text: TEXT } }));
    d.w.state.queue.push(jsonResponse(403, { error: { code: 'GRANT_DENIED' } }, `${ENDPOINT}/v1/runs/prepare`));
    assert.deepEqual(await d.w.send(dispatchMsg(d.view)), { ok: false, code: 'GRANT_DENIED' });
  });

  it('forged or malformed senders and shapes are refused without touching tabs, scripting or the network', async () => {
    const { w, view } = await pairedCaptured();
    const base = w.state.injected.length;
    for (const sender of [undefined, {}, { id: EXT_ID, url: `${PANEL}?x=1`, origin: ORIGIN, frameId: 0 }, { id: EXT_ID, url: `${ORIGIN}/background.js`, origin: ORIGIN, frameId: 0 }, { id: EXT_ID, url: 'https://chatgpt.com/c/1', origin: 'https://chatgpt.com', frameId: 0, tab: { id: 1 } }, { ...goodSender, frameId: 2 }]) {
      for (const m of [{ type: 'CAPTURE', tabId: 7, userActivation: true }, { type: 'GET_CAPTURE' }, dispatchMsg(view)]) assert.deepEqual(await w.send(m, sender), { ok: false, code: 'SENDER_DENIED' });
    }
    for (const bad of [{ type: 'CAPTURE', tabId: '7', userActivation: true }, { type: 'CAPTURE', tabId: -1.5, userActivation: true }, { type: 'CAPTURE', tabId: 7 }, { type: 'CAPTURE', tabId: 7, userActivation: 1 }, { type: 'CAPTURE', tabId: 7, userActivation: true, url: 'https://chatgpt.com' }, { type: 'GET_CAPTURE', x: 1 }]) {
      assert.deepEqual(await w.send(bad), { ok: false, code: badCode(bad) }, JSON.stringify(bad));
    }
    assert.equal(w.state.injected.length, base); assert.equal(w.state.calls.length, 0);
  });
});

describe('SW-055 static boundaries', () => {
  const worker = read('src', 'background', 'secureWorker.ts');
  const panelTs = read('src', 'sidepanel', 'main.ts');
  const panelHtml = read('src', 'sidepanel', 'index.html');
  const manifest = JSON.parse(read('manifest.secure.json'));
  const build = read('scripts', 'build.mjs');

  it('manifest: exactly sidePanel + activeTab + scripting, loopback host only, no content scripts, no chatgpt.com or wildcard host permission', () => {
    assert.deepEqual(manifest.permissions, ['sidePanel', 'activeTab', 'scripting', 'nativeMessaging']); // SW-062: nativeMessaging for the one-time bootstrap bridge
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
    for (const forbidden of ['content_scripts', 'externally_connectable', 'web_accessible_resources', 'optional_permissions', 'optional_host_permissions', 'commands']) assert.equal(forbidden in manifest, false, forbidden);
    const text = JSON.stringify(manifest).toLowerCase();
    for (const bad of ['chatgpt', '"tabs"', 'storage', 'cookies', 'webrequest', '<all_urls>', '*://', 'unlimitedstorage', 'debugger']) assert.equal(text.includes(bad), false, bad);
  });

  it('the worker holds the snapshot only in memory and never persists, renders or evaluates page text', () => {
    for (const bad of ['chrome.storage', 'localStorage', 'sessionStorage', 'indexedDB', 'chrome.cookies', 'eval(', 'new Function', 'innerHTML', 'insertAdjacentHTML', 'document.write', 'chrome.debugger', 'chrome.webRequest', 'executeScript({ target: { tabId, allFrames: true']) assert.equal(worker.includes(bad), false, bad);
    assert.match(worker, /allFrames: false/);
    assert.match(worker, /world: 'ISOLATED'/);
    assert.match(worker, /snap\.consumed = true; \/\/ spent BEFORE the network call/);
    const keys = /DISPATCH: \[([^\]]*)\]/.exec(worker)[1];
    assert.equal(/text|prompt/i.test(keys), false, 'DISPATCH carries no text field');
  });

  it('the panel previews with textContent in a read-only <pre> and never writes captured text anywhere else', () => {
    assert.match(panelHtml, /<pre id="cap-text"/);
    assert.equal(/<pre[^>]*(contenteditable|tabindex)/i.test(panelHtml), false);
    assert.equal(/innerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|localStorage|sessionStorage|document\.cookie/.test(panelTs), false);
    assert.match(panelTs, /show\('cap-text', String\(v\.text/);
    assert.equal(/\bfetch\s*\(|XMLHttpRequest|WebSocket/.test(panelTs), false);
    assert.match(panelHtml, /NON-QUALIFYING manual entry/, 'the typed-prompt path is labelled as non-qualifying');
  });

  it('build: the test capture origin needs --secure and --out-dir, is one exact loopback origin, and the default build never receives it', () => {
    assert.match(build, /--capture-test-origin=/);
    assert.match(build, /testOriginArg !== undefined && outArg === undefined/);
    assert.match(build, /\^http:\\\/\\\/127\\\.0\\\.0\\\.1:\[0-9\]\{1,5\}\$/);
    assert.match(build, /__CAPTURE_ORIGINS__: JSON\.stringify\(captureOrigins\)/);
    const secureBlock = build.slice(build.indexOf('async function buildSecure'), build.indexOf('async function build()'));
    assert.equal(/serviceWorker\.ts|captureSelection|manifest\.m03/.test(secureBlock), false, 'one worker per build; the fixture worker is never bundled into the secure build');
  });

  it('startup: the ordinary entry point supplies no launcher; the seam is construction-time, in-process, and names no process or executable API', () => {
    const main = read('..', 'daemon', 'src', 'bootstrap', 'main.ts').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    const secureMain = fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'src', 'bootstrap', 'secureMain.ts'), 'utf8');
    assert.equal(/createRunLauncher|runLauncher|launcher/i.test(main), false);
    assert.match(secureMain, /createRunLauncher\?: \(owners: \{ ledger: SqliteLedger; authority: PairedAuthority; coordinator: DurableIntentCoordinator; now: \(\) => number \}\) => QueuedRunLauncher/);
    assert.equal(/process\.env/.test(secureMain.slice(secureMain.indexOf('createRunLauncher'))), false, 'the seam is never read from the environment');
    assert.equal(/child_process|\bspawn\(|execFile|(?<![.\w])exec\(|\bfork\(|worker_threads/.test(secureMain), false);
  });
});
