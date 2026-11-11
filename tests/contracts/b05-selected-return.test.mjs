import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { buildSync } from 'esbuild';

/** SW-062: input that is not a recognisable message stays INVALID_REQUEST; a recognised message with a bad field is INVALID_FIELD (the field is named in the diag). */
const KNOWN_TYPES = new Set(['PAIR', 'PREPARE', 'CAPTURE', 'GET_CAPTURE', 'DISPATCH', 'PREPARE_RETURN', 'GET_RETURN', 'INSERT_RETURN', 'GET_STATUS', 'APPROVE', 'CANCEL', 'DISCONNECT', 'GET_DIAGNOSTICS', 'GET_WORKFLOW', 'RUN', 'REBIND_RETURN', 'SET_DEFAULT', 'DISMISS', 'REPAIR', 'CAPTURE_PASTED', 'COPY_RETURN']); // SW-062 workflow + SW-065 clipboard messages
const badCode = (m) => (m === null || typeof m !== 'object' || Array.isArray(m) || Object.prototype.toString.call(m) !== '[object Object]' || typeof m.type !== 'string' || !KNOWN_TYPES.has(m.type) ? 'INVALID_REQUEST' : 'INVALID_FIELD');


/** SW-062: failures now carry a public `diag`. The legacy assertions compare the typed reply only, so the diag is split off here and kept in globalThis.__lastDiag for the SW-062 suite. */
function stripDiag(r) {
  const c = JSON.parse(JSON.stringify(r));
  if (c && c.ok === false) { globalThis.__lastDiag = c.diag; delete c.diag; }
  return c;
}


/**
 * SW-058 (B05) contract tests: (1) the C08 return-snapshot policy and the C09 ledger storage, run against the REAL compiled daemon modules with a real
 * SQLite file; (2) the secure worker's PREPARE_RETURN / GET_RETURN / INSERT_RETURN contract, run against the REAL worker source bundled into a vm with a
 * FAKE chrome.tabs / chrome.scripting / fetch boundary. V2 evidence: it forces cases a browser cannot easily force. The real Chromium behaviour is in
 * tests/vertical/b05-secure-return.probe.mjs. Nothing here proves compatibility with chatgpt.com.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ext = path.join(ROOT, 'apps', 'extension');
const dist = (...p) => pathToFileURL(path.join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const { SqliteLedger, LEDGER_SCHEMA_VERSION, sha256Hex } = await import(dist('storage', 'sqliteLedger.js'));
const { decideReturnSnapshot, returnIdFor, RETURN_TEXT_MAX_BYTES } = await import(dist('artifacts', 'returnSnapshots.js'));
const sha = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');

// ----------------------------------------------------------------------------------------------------------------------------------------------
// (1) C08 policy: pure decision over committed evidence
// ----------------------------------------------------------------------------------------------------------------------------------------------

const GOOD_TEXT = '  keep\r\nexact\t\n```\ncode\n```\n\u00e9\u4e16\ud83d\ude80  \n';
const goodEvidence = (over = {}) => ({
  lifecycle: [], launch: { authorizationGrantId: 'g', executionIdentity: 'RESTRICTED_LOW_INTEGRITY', securityTier: 'PATH_CHECKS_ONLY' },
  outputEvents: [{ eventKind: 'agent_message', payload: { text: GOOD_TEXT, truncated: false } }],
  outcome: { processOutcome: 'EXITED', processLaunched: true, exitCode: 0, treeTerminated: true, childTokenVerified: true, cancellationRacing: false, finalMessage: GOOD_TEXT },
  git: {}, ...over,
});
const withOutcome = (o) => goodEvidence({ outcome: { ...goodEvidence().outcome, ...o } });

describe('SW-058 C08 return-snapshot policy (pure)', () => {
  it('a clean COMPLETED run yields exactly its reported final text, with a deterministic id bound to run and bytes', () => {
    const d = decideReturnSnapshot('run.x', 'COMPLETED', goodEvidence());
    assert.equal(d.kind, 'SNAPSHOT'); assert.equal(d.text, GOOD_TEXT, 'no trim, no newline change');
    assert.equal(d.returnId, returnIdFor('run.x', sha(GOOD_TEXT)));
    assert.match(d.returnId, /^ret\.[a-f0-9]{32}$/);
    assert.notEqual(returnIdFor('run.x', sha(GOOD_TEXT)), returnIdFor('run.y', sha(GOOD_TEXT)));
    assert.notEqual(returnIdFor('run.x', sha(GOOD_TEXT)), returnIdFor('run.x', sha(GOOD_TEXT + ' ')));
  });

  it('every state other than COMPLETED, and every unclean completion, is refused with a fixed code and no text', () => {
    for (const s of ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED', 'FAILED', 'CANCELLED', 'UNKNOWN']) {
      assert.deepEqual(decideReturnSnapshot('run.x', s, goodEvidence()), { kind: 'REFUSE', code: 'RUN_NOT_COMPLETED' }, s);
    }
    for (const [label, o] of [['not launched', { processLaunched: false }], ['nonzero exit', { exitCode: 3 }], ['timeout outcome', { processOutcome: 'TIMEOUT' }], ['tree unconfirmed', { treeTerminated: null }],
      ['tree not terminated', { treeTerminated: false }], ['child token unverified', { childTokenVerified: false }], ['racing cancel', { cancellationRacing: true }]]) {
      assert.deepEqual(decideReturnSnapshot('run.x', 'COMPLETED', withOutcome(o)), { kind: 'REFUSE', code: 'RUN_NOT_CLEAN_COMPLETION' }, label);
    }
    assert.equal(decideReturnSnapshot('run.x', 'COMPLETED', goodEvidence({ outcome: undefined })).code, 'RUN_NOT_CLEAN_COMPLETION');
    assert.equal(decideReturnSnapshot('run.x', 'COMPLETED', goodEvidence({ launch: undefined })).code, 'RUN_NOT_CLEAN_COMPLETION');
  });

  it('missing, whitespace-only, truncated, inconsistent, invalid or oversize text is refused; the cap counts UTF-8 BYTES', () => {
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', withOutcome({ finalMessage: null })).code, 'NO_FINAL_TEXT');
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', withOutcome({ finalMessage: ' \n\t ' })).code, 'NO_FINAL_TEXT');
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', goodEvidence({ outputEvents: [] })).code, 'FINAL_TEXT_UNVERIFIED');
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', goodEvidence({ outputEvents: [{ eventKind: 'agent_message', payload: { text: GOOD_TEXT, truncated: true } }] })).code, 'FINAL_TEXT_TRUNCATED');
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', goodEvidence({ outputEvents: [{ eventKind: 'agent_message', payload: { text: GOOD_TEXT + 'x', truncated: false } }] })).code, 'FINAL_TEXT_INCONSISTENT');
    for (const bad of ['a\u0000b', 'lone \ud800 high', 'lone \udc00 low']) {
      const ev = goodEvidence({ outcome: { ...goodEvidence().outcome, finalMessage: bad }, outputEvents: [{ eventKind: 'agent_message', payload: { text: bad, truncated: false } }] });
      assert.equal(decideReturnSnapshot('r', 'COMPLETED', ev).code, 'FINAL_TEXT_INVALID');
    }
    const mk = (t) => goodEvidence({ outcome: { ...goodEvidence().outcome, finalMessage: t }, outputEvents: [{ eventKind: 'agent_message', payload: { text: t, truncated: false } }] });
    assert.equal(RETURN_TEXT_MAX_BYTES, 16384);
    const edge = '\u4e16'.repeat(5461) + 'ab'; // 5461*3 + 2 = 16385 bytes: over by one byte although only 5463 code units
    assert.equal(Buffer.byteLength(edge, 'utf8'), 16385);
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', mk(edge)).code, 'FINAL_TEXT_TOO_LARGE');
    const ok = '\u4e16'.repeat(5461) + 'a'; // exactly 16384 bytes
    assert.equal(Buffer.byteLength(ok, 'utf8'), 16384);
    assert.equal(decideReturnSnapshot('r', 'COMPLETED', mk(ok)).kind, 'SNAPSHOT');
    assert.equal(JSON.stringify(decideReturnSnapshot('r', 'COMPLETED', mk(edge))).includes('\u4e16'), false, 'a refusal never carries output text');
  });
});

// ----------------------------------------------------------------------------------------------------------------------------------------------
// (2) C09: real SQLite
// ----------------------------------------------------------------------------------------------------------------------------------------------

function seededLedger() {
  const dir = fs.mkdtempSync(path.join(process.env.TEMP ?? os.tmpdir(), 'b05-ledger-'));
  const file = path.join(dir, 'ledger.db');
  const ledger = new SqliteLedger(file);
  const raw = new DatabaseSync(file);
  raw.exec('PRAGMA foreign_keys=ON');
  const now = '2026-11-06T00:00:00.000Z';
  raw.prepare('INSERT INTO projects (project_id, canonical_root, created_at) VALUES (?, ?, ?)').run('project.a', 'C:\\x\\a', now);
  for (const p of ['prin.one', 'prin.two']) raw.prepare('INSERT INTO principals (principal_id, exact_origin, token_sha256, token_expires_at, enabled) VALUES (?, ?, ?, ?, 1)').run(p, 'chrome-extension://' + 'a'.repeat(32), sha(p), '2999-01-01T00:00:00.000Z');
  const addRun = (runId, principal, state, text, over = {}) => {
    raw.prepare('INSERT INTO run_intents (run_id, principal_id, request_id, idempotency_key, request_fingerprint, project_id, plugin_id, operation_id, prompt_text, lifecycle_state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(runId, principal, 'req.' + runId, 'idem.' + runId, sha(runId), 'project.a', 'plugin.p', 'op.o', 'prompt', state, now, now);
    raw.prepare('INSERT INTO run_launches (run_id, authorization_grant_id, manifest_fingerprint, executable_sha256, execution_identity, security_tier, committed_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(runId, 'g', sha('m'), sha('e'), 'RESTRICTED_LOW_INTEGRITY', 'PATH_CHECKS_ONLY', now);
    raw.prepare('INSERT INTO run_outcomes (run_id, process_outcome, process_launched, exit_code, tree_terminated, child_token_verified, final_message, validation_status, cancellation_racing, recorded_at) VALUES (?, ?, 1, 0, 1, 1, ?, ?, 0, ?)')
      .run(runId, 'EXITED', text, 'NOT_VERIFIED', now);
    raw.prepare('INSERT INTO run_output_events (run_id, sequence_no, event_id, event_kind, payload_json, occurred_at) VALUES (?, 1, ?, ?, ?, ?)')
      .run(runId, 'evt.' + runId, 'agent_message', JSON.stringify({ text: over.eventText ?? text, truncated: over.truncated ?? false }), now);
  };
  const decide = (run, ev) => decideReturnSnapshot(run.runId, run.lifecycleState, ev);
  return { ledger, raw, addRun, decide, dir, file, now, close() { raw.close(); ledger.close(); fs.rmSync(dir, { recursive: true, force: true }); } };
}

describe('SW-058 C09 return_snapshots (real SQLite)', () => {
  it('schema v5 added the return table and its two immutability triggers (still present at v6); a v4 database migrates additively and a newer one fails closed', () => {
    assert.equal(LEDGER_SCHEMA_VERSION, 13); // SW-093 separately typed immutable applied outcome
    const s = seededLedger();
    try {
      assert.equal(s.raw.prepare('PRAGMA user_version').get().user_version, LEDGER_SCHEMA_VERSION);
      assert.ok(s.raw.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='return_snapshots'").get());
      assert.deepEqual(s.raw.prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='return_snapshots' ORDER BY name").all().map((r) => r.name), ['return_snapshots_no_delete', 'return_snapshots_no_update']);
      // a v4 database (no return table) migrates to v5 without touching existing rows
      const dir = fs.mkdtempSync(path.join(process.env.TEMP ?? os.tmpdir(), 'b05-mig-'));
      try {
        const f = path.join(dir, 'v4.db');
        new SqliteLedger(f).close();
        const r = new DatabaseSync(f); r.exec('DROP TABLE coding_actions; DROP TABLE coding_results; DROP TABLE coding_events; DROP TABLE coding_proposals; DROP TABLE coding_grants; DROP TABLE execution_evidence_events; DROP TABLE execution_evidence; DROP TABLE execution_telemetry_probe; DROP TABLE return_targets; DROP TABLE return_receipts; DROP TABLE workflow_preferences; DROP TABLE capture_snapshots; DROP TABLE installations; DROP TRIGGER grants_run_click_read_only_insert; DROP TRIGGER grants_consent_immutable; ALTER TABLE grants DROP COLUMN consent_mode; DROP TABLE return_snapshots; DROP TABLE provisioned_operations; PRAGMA user_version=4'); // SW-062: a genuine v4 shape also lacks the v7 artefacts r.close();
        const again = new SqliteLedger(f); again.close();
        const c = new DatabaseSync(f); assert.equal(c.prepare('PRAGMA user_version').get().user_version, LEDGER_SCHEMA_VERSION); assert.ok(c.prepare("SELECT 1 x FROM sqlite_master WHERE name='return_snapshots'").get()); c.exec(`PRAGMA user_version=${LEDGER_SCHEMA_VERSION + 1}`); c.close();
        assert.throws(() => new SqliteLedger(f), /LEDGER_SCHEMA_TOO_NEW/);
      } finally { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* SW-062: node:sqlite may keep the file open until its statements are collected; the scratch dir is task-local */ } }
    } finally { s.close(); }
  });

  it('creates the snapshot once, returns it idempotently, and stores the exact bytes with their digest', () => {
    const s = seededLedger();
    try {
      s.addRun('run.one', 'prin.one', 'COMPLETED', GOOD_TEXT);
      const a = s.ledger.prepareReturnSnapshot('prin.one', 'run.one', s.now, s.decide);
      assert.equal(a.kind, 'OK'); assert.equal(a.duplicate, false);
      assert.deepEqual([a.snapshot.text, a.snapshot.sha256, a.snapshot.bytes], [GOOD_TEXT, sha(GOOD_TEXT), Buffer.byteLength(GOOD_TEXT, 'utf8')]);
      const b = s.ledger.prepareReturnSnapshot('prin.one', 'run.one', '2030-01-01T00:00:00.000Z', s.decide);
      assert.equal(b.kind, 'OK'); assert.equal(b.duplicate, true); assert.equal(b.snapshot.returnId, a.snapshot.returnId); assert.equal(b.snapshot.createdAt, a.snapshot.createdAt, 'the original creation time is kept');
      assert.equal(s.raw.prepare('SELECT COUNT(*) n FROM return_snapshots').get().n, 1);
      const row = s.raw.prepare('SELECT * FROM return_snapshots').get();
      assert.equal(row.text_content, GOOD_TEXT); assert.equal(row.text_sha256, sha(GOOD_TEXT));
    } finally { s.close(); }
  });

  it('foreign and unknown runs are indistinguishable; unreturnable runs create no row and expose no text', () => {
    const s = seededLedger();
    try {
      s.addRun('run.one', 'prin.one', 'COMPLETED', GOOD_TEXT);
      s.addRun('run.unk', 'prin.one', 'UNKNOWN', GOOD_TEXT);
      s.addRun('run.cxl', 'prin.one', 'CANCELLED', GOOD_TEXT);
      s.addRun('run.trunc', 'prin.one', 'COMPLETED', GOOD_TEXT, { truncated: true });
      assert.deepEqual(s.ledger.prepareReturnSnapshot('prin.two', 'run.one', s.now, s.decide), { kind: 'NOT_FOUND' });
      assert.deepEqual(s.ledger.prepareReturnSnapshot('prin.two', 'run.missing', s.now, s.decide), { kind: 'NOT_FOUND' });
      for (const [id, code] of [['run.unk', 'RUN_NOT_COMPLETED'], ['run.cxl', 'RUN_NOT_COMPLETED'], ['run.trunc', 'FINAL_TEXT_TRUNCATED']]) assert.deepEqual(s.ledger.prepareReturnSnapshot('prin.one', id, s.now, s.decide), { kind: 'REFUSED', code }, id);
      assert.equal(s.raw.prepare('SELECT COUNT(*) n FROM return_snapshots').get().n, 0);
    } finally { s.close(); }
  });

  it('the stored snapshot is immutable (triggers) and a tampered row or a changed source is a CONFLICT that never overwrites or returns text', () => {
    const s = seededLedger();
    try {
      s.addRun('run.one', 'prin.one', 'COMPLETED', GOOD_TEXT);
      const a = s.ledger.prepareReturnSnapshot('prin.one', 'run.one', s.now, s.decide);
      assert.throws(() => s.raw.prepare('UPDATE return_snapshots SET text_content = ?').run('x'), /RETURN_SNAPSHOT_IMMUTABLE/);
      assert.throws(() => s.raw.prepare('DELETE FROM return_snapshots').run(), /RETURN_SNAPSHOT_IMMUTABLE/);
      // 1. someone with write access drops the trigger and rewrites the stored text: the digest no longer matches
      s.raw.exec('DROP TRIGGER return_snapshots_no_update');
      s.raw.prepare('UPDATE return_snapshots SET text_content = ?').run(GOOD_TEXT + 'tampered');
      const t = s.ledger.prepareReturnSnapshot('prin.one', 'run.one', s.now, s.decide);
      assert.deepEqual(t, { kind: 'CONFLICT', code: 'RETURN_SNAPSHOT_TAMPERED' }); assert.equal(JSON.stringify(t).includes('tampered'), false);
      // 2. the stored row is self-consistent again but the committed source evidence now says something else: conflict, never overwritten
      s.raw.prepare('UPDATE return_snapshots SET text_content = ?, text_sha256 = ?, text_bytes = ?').run('other', sha('other'), 5);
      assert.deepEqual(s.ledger.prepareReturnSnapshot('prin.one', 'run.one', s.now, s.decide), { kind: 'CONFLICT', code: 'RETURN_SNAPSHOT_CONFLICT' });
      assert.equal(s.raw.prepare('SELECT text_content t FROM return_snapshots').get().t, 'other', 'the ledger never rewrites a stored snapshot');
      void a;
    } finally { s.close(); }
  });
});

// ----------------------------------------------------------------------------------------------------------------------------------------------
// (3) Secure worker: PREPARE_RETURN / GET_RETURN / INSERT_RETURN against a fake Chrome boundary
// ----------------------------------------------------------------------------------------------------------------------------------------------

const EXT_ID = 'p'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const PANEL = `${ORIGIN}/sidepanel/index.html`;
const PORT = 41777;
const ENDPOINT = `http://127.0.0.1:${PORT}`;
const TEST_ORIGIN = 'http://127.0.0.1:5001';
const goodSender = Object.freeze({ id: EXT_ID, url: PANEL, origin: ORIGIN, frameId: 0 });

function makeWorker() {
  const out = buildSync({
    entryPoints: [path.join(ext, 'src', 'background', 'secureWorker.ts')], bundle: true, write: false, format: 'iife', platform: 'browser', target: 'es2022', logLevel: 'silent',
    define: { __CAPTURE_ORIGINS__: JSON.stringify(['https://chatgpt.com', TEST_ORIGIN]) },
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
const TAB = { id: 7, windowId: 3, active: true, url: `${TEST_ORIGIN}/a` };
const page = (over = {}) => [{ frameId: 0, documentId: 'DOC-1', result: { ok: true, text: 'select me', href: TAB.url, origin: TEST_ORIGIN, nonce: 'N-1', isTop: true, ...over.result }, ...over.frame }];
const insertOk = (text, over = {}) => [{ frameId: 0, documentId: 'DOC-1', result: { ok: true, readback: text, editor: 'TEXTAREA', ...over.result }, ...over.frame }];
const insertRefuse = (code) => [{ frameId: 0, documentId: 'DOC-1', result: { ok: false, code } }];
const RUN = 'run.cap1';
const snapJson = (text, over = {}) => ({ schemaVersion: 1, returnId: 'ret.' + sha(RUN + text).slice(0, 32), runId: RUN, text, sha256: sha(text), bytes: Buffer.byteLength(text, 'utf8'), provenance: 'RUN_FINAL_MESSAGE_AGENT_REPORTED', createdAt: new Date().toISOString(), duplicate: false, ...over });
const returnOk = (text, over = {}, status = 201) => jsonResponse(status, snapJson(text, over), `${ENDPOINT}/v1/runs/${RUN}/return`);
const FINAL = '  final answer\n```\ncode\n```\n\u00e9\u4e16\ud83d\ude80  \n';

async function departed() {
  const w = makeWorker();
  w.state.tabs.set(7, { ...TAB });
  w.state.scriptQueue.push(page());
  const cap = await w.send({ type: 'CAPTURE', tabId: 7, userActivation: true });
  assert.equal(cap.ok, true, JSON.stringify(cap));
  w.state.queue.push(jsonResponse(200, { schemaVersion: 1, principalId: 'prin.x', bearerToken: 'SECRET_BEARER_VALUE_123', pairedOrigin: ORIGIN, expiresAt: new Date(Date.now() + 3600e3).toISOString() }, `${ENDPOINT}/v1/pairing/complete`));
  assert.equal((await w.send({ type: 'PAIR', port: PORT, challengeId: 'chal.abc', code: 'CODE_0123456789' })).ok, true);
  w.state.scriptQueue.push(page());
  w.state.queue.push((url, init) => Promise.resolve(jsonResponse(202, { schemaVersion: 1, requestId: JSON.parse(init.body).requestId, runId: RUN, lifecycleState: 'AWAITING_USER_APPROVAL', duplicate: false, createdAt: new Date().toISOString() }, `${ENDPOINT}/v1/runs/prepare`)));
  const d = await w.send({ type: 'DISPATCH', captureId: cap.view.captureId, projectId: 'project.a', pluginId: 'plugin.b', operationId: 'op.c' });
  assert.equal(d.ok, true, JSON.stringify(d));
  w.state.calls.length = 0; w.state.injected.length = 0;
  return w;
}
async function prepared(text = FINAL) {
  const w = await departed();
  w.state.queue.push(returnOk(text));
  const r = await w.send({ type: 'PREPARE_RETURN', runId: RUN });
  assert.equal(r.ok, true, JSON.stringify(r));
  w.state.calls.length = 0;
  return { w, view: r.view };
}
const insertMsg = (view, over = {}) => ({ type: 'INSERT_RETURN', returnId: view.returnId, userActivation: true, ...over });
const insertCalls = (w) => w.state.injected.filter((i) => typeof i.func === 'function' && /prompt-textarea/.test(i.func.toString()));

describe('SW-058 worker PREPARE_RETURN / GET_RETURN', () => {
  it('prepares only for a run this worker dispatched from a captured tab, holds a digest-checked snapshot, and previews it without any injection or extra request', async () => {
    const stranger = makeWorker(); // a worker that never dispatched this run (for example after a restart) has no origin binding
    stranger.state.queue.push(returnOk(FINAL));
    assert.deepEqual(await stranger.send({ type: 'PREPARE_RETURN', runId: RUN }), { ok: false, code: 'NOT_PAIRED' });
    const w = await departed();
    assert.deepEqual(await w.send({ type: 'PREPARE_RETURN', runId: 'run.other' }), { ok: false, code: 'NO_ORIGIN_BINDING' });
    assert.equal(w.state.calls.length, 0, 'no request is made for a run with no origin binding');
    w.state.queue.push(returnOk(FINAL));
    const r = await w.send({ type: 'PREPARE_RETURN', runId: RUN });
    assert.equal(r.ok, true); assert.equal(r.type, 'RETURN_PREPARED');
    assert.deepEqual([r.view.text, r.view.sha256, r.view.bytes, r.view.state, r.view.provenance, r.view.source], [FINAL, sha(FINAL), Buffer.byteLength(FINAL, 'utf8'), 'PREPARED', 'RUN_FINAL_MESSAGE_AGENT_REPORTED', TAB.url]);
    assert.ok(r.view.warnings.some((x) => x.startsWith('AGENT_REPORTED_TEXT')));
    assert.equal(w.state.calls.length, 1); assert.equal(w.state.calls[0].url, `${ENDPOINT}/v1/runs/${RUN}/return`); assert.equal(w.state.calls[0].init.method, 'POST'); assert.equal(w.state.calls[0].init.headers.authorization, 'Bearer SECRET_BEARER_VALUE_123');
    assert.deepEqual(JSON.parse(w.state.calls[0].init.body), { schemaVersion: 1 });
    assert.deepEqual((await w.send({ type: 'GET_RETURN' })).view, r.view);
    assert.equal(w.state.calls.length, 1, 'preview is a read of the held snapshot'); assert.equal(w.state.injected.length, 0, 'preparing and previewing never touch a page');
  });

  it('distrusts a daemon answer whose digest, byte count or run does not match, and forwards only the two allowlisted return refusals', async () => {
    for (const [label, body] of [
      ['digest does not match the text', snapJson(FINAL, { sha256: sha('different') })],
      ['byte count does not match', snapJson(FINAL, { bytes: 5 })],
      ['another run', snapJson(FINAL, { runId: 'run.other' })],
      ['unknown field', { ...snapJson(FINAL), extra: 1 }],
      ['over the cap', snapJson('x'.repeat(16385), { bytes: 16385 })],
    ]) {
      const w = await departed();
      w.state.queue.push(jsonResponse(201, body, `${ENDPOINT}/v1/runs/${RUN}/return`));
      assert.deepEqual(await w.send({ type: 'PREPARE_RETURN', runId: RUN }), { ok: false, code: 'UNEXPECTED_RESPONSE' }, label);
      assert.equal((await w.send({ type: 'GET_RETURN' })).type, 'NO_RETURN_HELD', label + ': nothing is held');
    }
    for (const [status, code, expect] of [[409, 'RETURN_NOT_AVAILABLE', 'RETURN_NOT_AVAILABLE'], [409, 'RETURN_CONFLICT', 'RETURN_CONFLICT'], [403, 'GRANT_DENIED', 'GRANT_DENIED'], [404, 'NOT_FOUND', 'NOT_FOUND'], [409, 'SOME_SECRET_TEXT_CODE', 'STATE_CONFLICT']]) {
      const w = await departed();
      w.state.queue.push(jsonResponse(status, { error: { code } }, `${ENDPOINT}/v1/runs/${RUN}/return`));
      const r = await w.send({ type: 'PREPARE_RETURN', runId: RUN });
      assert.deepEqual(r, { ok: false, code: expect }, `${status} ${code}`);
    }
  });

  it('a new preparation discards the previous one; DISCONNECT forgets bindings and the held return; malformed shapes are refused before any network', async () => {
    const { w } = await prepared();
    w.state.queue.push(returnOk(FINAL, {}, 201));
    w.state.queue.push(jsonResponse(409, { error: { code: 'RETURN_NOT_AVAILABLE' } }, `${ENDPOINT}/v1/runs/${RUN}/return`));
    assert.equal((await w.send({ type: 'PREPARE_RETURN', runId: RUN })).ok, true);
    assert.equal((await w.send({ type: 'PREPARE_RETURN', runId: RUN })).ok, false);
    assert.equal((await w.send({ type: 'GET_RETURN' })).type, 'NO_RETURN_HELD', 'a failed preparation leaves nothing held');
    w.state.calls.length = 0;
    for (const bad of [{ type: 'PREPARE_RETURN' }, { type: 'PREPARE_RETURN', runId: 'a/b' }, { type: 'PREPARE_RETURN', runId: RUN, text: 'x' }, { type: 'GET_RETURN', x: 1 },
      { type: 'INSERT_RETURN', returnId: 'ret.zz', userActivation: true }, { type: 'INSERT_RETURN', returnId: 'ret.' + 'a'.repeat(32) }, { type: 'INSERT_RETURN', returnId: 'ret.' + 'a'.repeat(32), userActivation: 'yes' },
      { type: 'INSERT_RETURN', returnId: 'ret.' + 'a'.repeat(32), userActivation: true, text: 'replacement' }, { type: 'INSERT_RETURN', returnId: 'ret.' + 'a'.repeat(32), userActivation: true, markdownSnippet: 'x' }]) {
      assert.deepEqual(await w.send(bad), { ok: false, code: badCode(bad) }, JSON.stringify(bad));
    }
    assert.equal(w.state.calls.length, 0);
    const d = await prepared();
    assert.equal((await d.w.send({ type: 'DISCONNECT' })).type, 'DISCONNECTED');
    assert.equal((await d.w.send({ type: 'GET_RETURN' })).type, 'NO_RETURN_HELD');
    d.w.state.queue.push(returnOk(FINAL));
    assert.deepEqual(await d.w.send({ type: 'PREPARE_RETURN', runId: RUN }), { ok: false, code: 'NOT_PAIRED' });
  });

  it('forged senders cannot prepare, preview or insert; nothing is requested or injected', async () => {
    const { w, view } = await prepared();
    for (const sender of [undefined, {}, { id: EXT_ID, url: `${PANEL}?x=1`, origin: ORIGIN, frameId: 0 }, { id: EXT_ID, url: `${ORIGIN}/background.js`, origin: ORIGIN, frameId: 0 }, { id: EXT_ID, url: 'https://chatgpt.com/c/1', origin: 'https://chatgpt.com', frameId: 0, tab: { id: 1 } }, { ...goodSender, frameId: 2 }]) {
      for (const m of [{ type: 'PREPARE_RETURN', runId: RUN }, { type: 'GET_RETURN' }, insertMsg(view)]) assert.deepEqual(await w.send(m, sender), { ok: false, code: 'SENDER_DENIED' });
    }
    assert.equal(w.state.calls.length, 0); assert.equal(w.state.injected.length, 0);
  });
});

describe('SW-058 worker INSERT_RETURN', () => {
  it('inserts exactly the held bytes once: re-checks the daemon, the tab and the document, injects ONE function with only the text and the nonce, and claims INSERTED only after readback', async () => {
    const { w, view } = await prepared();
    w.state.queue.push(returnOk(FINAL, {}, 200));
    w.state.scriptQueue.push(insertOk(FINAL));
    const r = await w.send(insertMsg(view));
    assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.type, 'INSERTED');
    assert.deepEqual(r.receipt, { returnId: view.returnId, runId: RUN, sha256: sha(FINAL), bytes: Buffer.byteLength(FINAL, 'utf8'), insertionMode: 'DOM_TEXTAREA', editor: 'TEXTAREA', readback: 'MATCH', submission: 'NOT_SUBMITTED_BY_EXTENSION' });
    assert.equal(w.state.calls.length, 1, 'one daemon re-check before touching the page'); assert.equal(w.state.calls[0].url, `${ENDPOINT}/v1/runs/${RUN}/return`);
    assert.equal(w.state.injected.length, 1);
    const inj = w.state.injected[0];
    assert.deepEqual(JSON.parse(JSON.stringify(inj.target)), { tabId: 7, documentIds: ['DOC-1'] }); assert.equal(inj.world, 'ISOLATED'); assert.equal(typeof inj.func, 'function');
    assert.deepEqual(JSON.parse(JSON.stringify(inj.args)), [FINAL, 'N-1'],'the page function receives the exact text and the per-document nonce, nothing else');
    assert.equal(Object.keys(inj).sort().join(','), 'args,func,target,world', 'no files, code string or broad frame selection');
    assert.equal((await w.send({ type: 'GET_RETURN' })).view.state, 'INSERTED');
    assert.deepEqual(await w.send(insertMsg(view)), { ok: false, code: 'ALREADY_INSERTED' });
    assert.equal(w.state.injected.length, 1, 'a second click injected nothing'); assert.equal(w.state.calls.length, 1, 'and asked the daemon nothing');
    assert.equal(JSON.stringify(r).includes('SECRET_BEARER_VALUE_123'), false);
  });

  it('refuses before touching the page: no user action, unknown/foreign return id, expired binding, revoked bearer, revoked grant, changed or tampered snapshot', async () => {
    let { w, view } = await prepared();
    assert.deepEqual(await w.send(insertMsg(view, { userActivation: false })), { ok: false, code: 'NO_USER_ACTION' });
    assert.deepEqual(await w.send(insertMsg(view, { returnId: 'ret.' + 'b'.repeat(32) })), { ok: false, code: 'NO_RETURN' });
    assert.equal(w.state.calls.length, 0); assert.equal(w.state.injected.length, 0);
    for (const [label, queued, code] of [
      ['bearer revoked (401)', jsonResponse(401, { error: { code: 'UNAUTHENTICATED' } }, `${ENDPOINT}/v1/runs/${RUN}/return`), 'UNAUTHENTICATED'],
      ['grant revoked (403)', jsonResponse(403, { error: { code: 'GRANT_DENIED' } }, `${ENDPOINT}/v1/runs/${RUN}/return`), 'GRANT_DENIED'],
      ['snapshot tampered (409)', jsonResponse(409, { error: { code: 'RETURN_CONFLICT' } }, `${ENDPOINT}/v1/runs/${RUN}/return`), 'RETURN_CONFLICT'],
      ['same id, different bytes', returnOk(FINAL + 'x', { returnId: view.returnId }), 'RETURN_CHANGED'],
      ['different id', returnOk(FINAL + 'x'), 'RETURN_CHANGED'],
      ['daemon unreachable', () => Promise.reject(new TypeError('Failed to fetch')), 'DAEMON_UNREACHABLE'],
    ]) {
      ({ w, view } = await prepared());
      w.state.queue.push(queued);
      assert.deepEqual(await w.send(insertMsg(view)), { ok: false, code }, label);
      assert.equal(w.state.injected.length, 0, label + ': the page was never touched');
    }
    ({ w, view } = await prepared());
    w.state.now += 31 * 60_000;
    assert.deepEqual(await w.send(insertMsg(view)), { ok: false, code: 'RETURN_EXPIRED' });
    assert.equal(w.state.injected.length, 0);
  });

  it('every tab change since departure refuses BEFORE injection: not active, gone, other window, other URL, other origin', async () => {
    for (const [label, mutate, code] of [
      ['user switched to another tab', (w) => w.state.tabs.set(7, { ...TAB, active: false }), 'TAB_CHANGED'],
      ['tab closed', (w) => w.state.tabs.delete(7), 'TAB_UNAVAILABLE'],
      ['moved to another window', (w) => w.state.tabs.set(7, { ...TAB, windowId: 99 }), 'TAB_CHANGED'],
      ['URL changed in place', (w) => w.state.tabs.set(7, { ...TAB, url: `${TEST_ORIGIN}/a?moved=1` }), 'TAB_CHANGED'],
      ['navigated to a non-allowlisted origin', (w) => w.state.tabs.set(7, { ...TAB, url: 'https://evil.example/' }), 'ORIGIN_NOT_ALLOWED'],
    ]) {
      const { w, view } = await prepared();
      mutate(w);
      w.state.queue.push(returnOk(FINAL, {}, 200));
      assert.deepEqual(await w.send(insertMsg(view)), { ok: false, code }, label);
      assert.equal(w.state.injected.length, 0, label);
    }
  });

  it('maps page refusals to fixed codes, treats an injection failure or a malformed result as a refusal, and never claims INSERTED without a byte-exact readback', async () => {
    for (const [label, script, code] of [
      ['document replaced (no nonce in the new isolated world)', insertRefuse('DOCUMENT_CHANGED'), 'DOCUMENT_CHANGED'],
      ['composer missing/hidden', insertRefuse('COMPOSER_UNAVAILABLE'), 'COMPOSER_UNAVAILABLE'],
      ['composer is not a textarea', insertRefuse('COMPOSER_UNSUPPORTED'), 'COMPOSER_UNSUPPORTED'],
      ['SW-061 more than one composer matched', insertRefuse('COMPOSER_AMBIGUOUS'), 'COMPOSER_AMBIGUOUS'],
      ['draft not empty', insertRefuse('COMPOSER_NOT_EMPTY'), 'COMPOSER_NOT_EMPTY'],
      ['page-side rollback after mismatch', insertRefuse('READBACK_MISMATCH'), 'READBACK_MISMATCH'],
      ['not the top frame', insertRefuse('NOT_TOP_FRAME'), 'NOT_TOP_FRAME'],
      ['unknown page code', insertRefuse('SOMETHING_ELSE'), 'INSERT_FAILED'],
      ['no activeTab/host grant (executeScript rejects)', new Error('Cannot access contents of the page'), 'INSERT_NOT_PERMITTED'],
      ['two results', [...insertOk(FINAL), ...insertOk(FINAL)], 'INSERT_FAILED'],
      ['non-top frame result', insertOk(FINAL, { frame: { frameId: 4 } }), 'INSERT_FAILED'],
      ['missing documentId', [{ frameId: 0, result: { ok: true, readback: FINAL } }], 'INSERT_FAILED'],
      ['readback differs (LF for CRLF)', insertOk(FINAL.replace(/\n/g, '\r\n').slice(0, 5)), 'READBACK_MISMATCH'],
      ['readback missing', insertOk(FINAL, { result: { readback: undefined } }), 'READBACK_MISMATCH'],
      ['readback from a different document', insertOk(FINAL, { frame: { documentId: 'DOC-2' } }), 'READBACK_MISMATCH'],
    ]) {
      const { w, view } = await prepared();
      w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push(script);
      assert.deepEqual(await w.send(insertMsg(view)), { ok: false, code }, label);
      assert.equal((await w.send({ type: 'GET_RETURN' })).view.state, 'PREPARED', label + ': not reported inserted');
    }
  });

  it('a failed attempt can be retried by a fresh user action, and concurrent clicks cannot both inject', async () => {
    const { w, view } = await prepared();
    w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push(insertRefuse('COMPOSER_NOT_EMPTY'));
    assert.equal((await w.send(insertMsg(view))).code, 'COMPOSER_NOT_EMPTY');
    w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push(insertOk(FINAL));
    assert.equal((await w.send(insertMsg(view))).type, 'INSERTED');
    const c = await prepared();
    c.w.state.queue.push(() => new Promise((r) => setTimeout(() => r(returnOk(FINAL, {}, 200)), 30)), returnOk(FINAL, {}, 200));
    c.w.state.scriptQueue.push(insertOk(FINAL), insertOk(FINAL));
    const both = await Promise.all([c.w.send(insertMsg(c.view)), c.w.send(insertMsg(c.view))]);
    assert.deepEqual(both.map((r) => r.ok).sort(), [false, true]);
    assert.equal(both.find((r) => !r.ok).code, 'BUSY');
    assert.equal(c.w.state.injected.length, 1, 'exactly one injection for two simultaneous clicks');
  });

  it('SW-060 editor class: the receipt names the editor that took the draft; an unknown or missing editor in the page result is never reported as inserted', async () => {
    for (const [label, over, expect] of [['textarea', { result: { editor: 'TEXTAREA' } }, 'TEXTAREA'], ['rich contenteditable', { result: { editor: 'CONTENTEDITABLE' } }, 'CONTENTEDITABLE'], ['SW-061 validated ProseMirror composer', { result: { editor: 'PROSEMIRROR' } }, 'PROSEMIRROR']]) {
      const { w, view } = await prepared();
      w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push(insertOk(FINAL, over));
      const r = await w.send(insertMsg(view));
      assert.equal(r.type, 'INSERTED', label); assert.equal(r.receipt.editor, expect, label); assert.equal(r.receipt.readback, 'MATCH'); assert.equal(r.receipt.submission, 'NOT_SUBMITTED_BY_EXTENSION');
    }
    for (const [label, over] of [['unknown editor', { result: { editor: 'WYSIWYG' } }], ['no editor reported', { result: { editor: undefined } }]]) {
      const { w, view } = await prepared();
      w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push(insertOk(FINAL, over));
      assert.deepEqual(await w.send(insertMsg(view)), { ok: false, code: 'INSERT_FAILED' }, label);
      assert.equal((await w.send({ type: 'GET_RETURN' })).view.state, 'PREPARED', label);
    }
  });

  it('SW-061 a page failure carries only fixed-vocabulary facts (candidate count, whether the draft was restored); page-supplied free text is dropped', async () => {
    for (const [label, result, code, note] of [
      ['no candidate', { ok: false, code: 'COMPOSER_UNAVAILABLE', detail: 'CANDIDATES=0' }, 'COMPOSER_UNAVAILABLE', 'CANDIDATES=0'],
      ['ambiguity', { ok: false, code: 'COMPOSER_AMBIGUOUS', detail: 'CANDIDATES=2' }, 'COMPOSER_AMBIGUOUS', 'CANDIDATES=2'],
      ['rolled back', { ok: false, code: 'READBACK_MISMATCH', restored: true }, 'READBACK_MISMATCH', 'DRAFT_RESTORED'],
      ['rollback not verified', { ok: false, code: 'READBACK_MISMATCH', restored: false }, 'READBACK_MISMATCH', 'DRAFT_NOT_RESTORED_CHECK_COMPOSER'],
      ['hostile detail text is dropped', { ok: false, code: 'COMPOSER_UNAVAILABLE', detail: 'my secret prompt text' }, 'COMPOSER_UNAVAILABLE', undefined],
    ]) {
      const { w, view } = await prepared();
      w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push([{ frameId: 0, documentId: 'DOC-1', result }]);
      const r = await w.send(insertMsg(view));
      assert.equal(r.code, code, label);
      assert.equal(globalThis.__lastDiag.note, note, label);
      assert.equal(JSON.stringify(globalThis.__lastDiag).includes('secret'), false, label);
      assert.equal(typeof globalThis.__lastDiag.action, 'string', label);
    }
  });

  it('a restarted worker holds no return and no origin: insert and prepare both fail closed', async () => {
    const fresh = makeWorker();
    assert.deepEqual(await fresh.send({ type: 'INSERT_RETURN', returnId: 'ret.' + 'c'.repeat(32), userActivation: true }), { ok: false, code: 'NO_RETURN' });
    assert.equal((await fresh.send({ type: 'GET_RETURN' })).type, 'NO_RETURN_HELD');
    assert.equal(fresh.state.injected.length, 0);
  });
});

// ----------------------------------------------------------------------------------------------------------------------------------------------
// (4) Static boundaries
// ----------------------------------------------------------------------------------------------------------------------------------------------

describe('SW-058 static boundaries', () => {
  const strip = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
  const insertTs = strip(fs.readFileSync(path.join(ext, 'src', 'content', 'secureInsert.ts'), 'utf8'));
  const worker = strip(fs.readFileSync(path.join(ext, 'src', 'background', 'secureWorker.ts'), 'utf8'));
  const panelTs = strip(fs.readFileSync(path.join(ext, 'src', 'sidepanel', 'main.ts'), 'utf8'));
  const panelHtml = fs.readFileSync(path.join(ext, 'src', 'sidepanel', 'index.html'), 'utf8');
  const manifest = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.secure.json'), 'utf8'));
  const routes = strip(fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'src', 'transports', 'http', 'secureRoutes.ts'), 'utf8'));
  const snaps = strip(fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'src', 'artifacts', 'returnSnapshots.ts'), 'utf8'));

  it('the insertion function writes a draft and nothing else: no HTML, no eval, no clipboard, no key press, no click, no submit, no chrome API, no import', () => {
    for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'clipboard', 'eval(', 'new Function', 'chrome.', 'import ', 'require(', 'fetch(', 'XMLHttpRequest', 'sendBeacon', 'localStorage', 'sessionStorage', 'indexedDB',
      'KeyboardEvent', 'MouseEvent', '.click(', '.submit(', 'requestSubmit', 'form.', "'keydown'", "'keypress'", "'Enter'", 'location.', 'window.open', 'postMessage']) {
      assert.equal(insertTs.includes(bad), false, bad);
    }
    // SW-064 (deliberate change of this pin): native editing replaces foreign DOM writes. execCommand is allowed ONLY for the three plain-text commands
    // below, and the composer is focused in exactly three reviewed sites (textarea write, contenteditable write and rollback) - never any other element.
    const cmds = Array.from(insertTs.matchAll(/execCommand\(\s*'([A-Za-z]+)'/g)).map((m) => m[1]).sort();
    assert.deepEqual(cmds, ['delete', 'insertParagraph', 'insertText'], 'only the reviewed plain-text editing commands');
    assert.equal((insertTs.match(/execCommand\(/g) ?? []).length, 3, 'no execCommand with a computed command name');
    assert.equal((insertTs.match(/\.focus\(/g) ?? []).length, 3); assert.equal((insertTs.match(/\bel\.focus\(/g) ?? []).length, 3, 'only the validated composer is ever focused');
    assert.equal(/['"](cut|paste|copy|insertHTML|insertHtml|insertImage|createLink|paste)['"]/.test(insertTs), false, 'no clipboard-like or HTML-producing editing command');
    assert.equal((insertTs.match(/dispatchEvent/g) ?? []).length, 1, 'one dispatch site, firing only the input event (write and rollback share it)');
    assert.equal((insertTs.match(/new Event\('input', \{ bubbles: true \}\)/g) ?? []).length, 1); assert.equal((insertTs.match(/new [A-Za-z]*Event\(/g) ?? []).length, 1, 'no other event type is ever constructed'); assert.equal(/innerHTML|outerHTML|DOMParser|createContextualFragment/.test(insertTs), false, 'text nodes only: no HTML parsing');
    assert.match(insertTs, /window !== window\.top/); assert.match(insertTs, /__centcomDocNonce/); assert.match(insertTs, /el\.value !== ''/); assert.match(insertTs, /el\.value !== text/);
  });

  it('the worker never submits, presses keys or clicks on a page, and uses the insertion function only through the one hardened call', () => {
    for (const bad of ['dispatchEvent', 'KeyboardEvent', '.click(', 'requestSubmit', 'execCommand', 'clipboard', 'USER_SUBMITTED']) assert.equal(worker.includes(bad), false, bad);
    assert.equal((worker.match(/insertInPage/g) ?? []).length, 2, 'one import and one use');
    assert.match(worker, /submission: 'NOT_SUBMITTED_BY_EXTENSION'/);
    assert.match(worker, /h\.state = 'INSERTED';/);
  });

  it('manifest is unchanged by B05: exactly the three B04 permissions, loopback host only, no content script', () => {
    assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
    for (const k of ['content_scripts', 'optional_permissions', 'optional_host_permissions', 'externally_connectable', 'web_accessible_resources']) assert.equal(k in manifest, false, k);
    for (const bad of ['clipboardread', 'clipboardwrite', 'tabs', 'storage', 'cookies', 'webrequest', 'debugger']) assert.equal(JSON.stringify(manifest).toLowerCase().includes(`"${bad}"`), false, bad);
  });

  it('the panel previews the return with textContent in a read-only <pre>, has exactly two return buttons, and sends no text', () => {
    assert.match(panelHtml, /<pre id="ret-text"/); assert.equal(/<pre[^>]*(contenteditable|tabindex)/i.test(panelHtml), false);
    assert.match(panelTs, /show\('ret-text', String\(v\.text/);
    assert.equal((panelHtml.match(/id="(prepare-return-btn|insert-return-btn)"/g) ?? []).length, 2);
    assert.equal(/innerHTML|insertAdjacentHTML|eval\(|new Function|localStorage|sessionStorage/.test(panelTs), false);
    // SW-065 (deliberate change of this pin: "no clipboard" becomes an exact allowlist). The panel WRITES the clipboard at exactly one site (Copy Result,
    // a ClipboardItem inside the click) and NEVER reads it: no read API, no execCommand, no copy/cut listener, no polling. Pasted input comes only from the
    // clipboardData of a paste event on the one paste box, plain-text flavor only.
    assert.equal((panelTs.match(/navigator\.clipboard\.write\(/g) ?? []).length, 1, 'one clipboard write site');
    assert.equal((panelTs.match(/\.clipboard\b/g) ?? []).length, 2, 'the write site and its availability check: no other clipboard API access');
    assert.equal(/readText|clipboard\.read\(|execCommand|setInterval|['"](copy|cut)['"]/.test(panelTs), false, 'never reads or monitors the clipboard');
    assert.equal((panelTs.match(/addEventListener\('paste'/g) ?? []).length, 1); assert.match(panelTs, /pasteBox\.addEventListener\('paste'/);
    assert.equal(/document\.addEventListener|window\.addEventListener/.test(panelTs), false, 'no page-wide listener');
    assert.deepEqual([...panelTs.matchAll(/getData\('([^']+)'\)/g)].map((m) => m[1]), ['text/plain'], 'the plain-text flavor only; HTML is never read');
    const insertSend = /type: 'INSERT_RETURN'[^}]*\}/.exec(panelTs)[0];
    assert.equal(/text|markdown/i.test(insertSend), false, 'the insert message carries a return id and a user-action flag only');
  });

  it('the daemon side: the return route is a JSON POST behind authenticate(), is own-run only, re-checks the grant, and names no driver, process or path API', () => {
    const route = routes.slice(routes.indexOf("app.post('/v1/runs/:runId/return'"), routes.indexOf('function sendDecision('));
    assert.match(route, /const principal = authenticate\(req, reply\);/);
    assert.match(route, /PrepareReturnRequestV1Schema\.safeParse\(req\.body\)/);
    assert.match(route, /getRunDetailForPrincipal\(principal\.principalId, runId\)/);
    assert.match(route, /authority\.authorize\(principal\.principalId, run\.projectId, run\.pluginId, run\.operationId\)/);
    assert.equal(/launcher|spawn|child_process|execFile|readFile|path\./.test(route), false);
    assert.equal(/child_process|spawn|execFile|node:fs|readFile|node:path|process\.env/.test(snaps), false, 'the C08 policy is pure');
    assert.equal(/app\.get\([^)]*return/.test(routes), false, 'there is no GET form of the return route');
  });
});

// ----------------------------------------------------------------------------------------------------------------------------------------------
// SW-065 COPY_RETURN (worker side of Copy Result): the worker releases the exact immutable result for the panel's own clipboard write, only after the
// daemon re-served exactly those bytes; it touches no page, records no insertion, and refuses tampered, changed, empty, revoked or unreachable results.
// ----------------------------------------------------------------------------------------------------------------------------------------------

describe('SW-065 worker COPY_RETURN', () => {
  const copyMsg = (view, over = {}) => ({ type: 'COPY_RETURN', returnId: view.returnId, userActivation: true, ...over });

  it('releases exactly the held bytes after ONE daemon re-check, touches no page and leaves Insert Draft available; repeating it is harmless', async () => {
    const { w, view } = await prepared();
    for (let i = 0; i < 2; i += 1) {
      w.state.queue.push(returnOk(FINAL, {}, 200));
      const r = await w.send(copyMsg(view));
      assert.deepEqual(r, { ok: true, type: 'RETURN_TEXT', returnId: view.returnId, runId: RUN, text: FINAL, sha256: sha(FINAL), bytes: Buffer.byteLength(FINAL, 'utf8') }, 'markdown fences, Unicode, leading/trailing spaces and the final LF are exact');
    }
    assert.equal(w.state.calls.length, 2); assert.ok(w.state.calls.every((c) => c.url === `${ENDPOINT}/v1/runs/${RUN}/return`), 'only the snapshot route is read; no receipt is recorded');
    assert.equal(w.state.injected.length, 0, 'copying never touches a page');
    assert.equal((await w.send({ type: 'GET_RETURN' })).view.state, 'PREPARED', 'copying is not insertion');
    w.state.queue.push(returnOk(FINAL, {}, 200)); w.state.scriptQueue.push(insertOk(FINAL));
    assert.equal((await w.send(insertMsg(view))).type, 'INSERTED', 'Insert Draft still works after copying');
    w.state.queue.push(returnOk(FINAL, {}, 200));
    assert.equal((await w.send(copyMsg(view))).text, FINAL, 'and the result can still be copied after it was inserted');
  });

  it('refuses without a click, for a malformed id, and releases nothing for a changed, tampered, empty, revoked or unreachable result', async () => {
    let { w, view } = await prepared();
    assert.deepEqual(await w.send(copyMsg(view, { userActivation: false })), { ok: false, code: 'NO_USER_ACTION' });
    assert.deepEqual(await w.send(copyMsg(view, { returnId: 'ret.XYZ' })), { ok: false, code: 'INVALID_FIELD' });
    assert.deepEqual(await w.send({ ...copyMsg(view), text: 'smuggled' }), { ok: false, code: 'INVALID_FIELD' }, 'the copy message can carry no text');
    assert.equal(w.state.calls.length, 0);
    for (const [label, queued, code] of [
      ['grant revoked (403)', jsonResponse(403, { error: { code: 'GRANT_DENIED' } }, `${ENDPOINT}/v1/runs/${RUN}/return`), 'GRANT_DENIED'],
      ['bearer revoked (401)', jsonResponse(401, { error: { code: 'UNAUTHENTICATED' } }, `${ENDPOINT}/v1/runs/${RUN}/return`), 'UNAUTHENTICATED'],
      ['same id, different bytes', returnOk(FINAL + 'x', { returnId: view.returnId }), 'RETURN_CHANGED'],
      ['digest does not match the bytes', returnOk(FINAL, { sha256: sha('other') }), 'UNEXPECTED_RESPONSE'],
      ['EMPTY output (a daemon never serves it; a forged one is refused)', returnOk('', { returnId: view.returnId, sha256: sha(''), bytes: 0 }), 'UNEXPECTED_RESPONSE'],
      ['no result yet', jsonResponse(409, { error: { code: 'RETURN_NOT_AVAILABLE' } }, `${ENDPOINT}/v1/runs/${RUN}/return`), 'RETURN_NOT_AVAILABLE'],
      ['daemon unreachable', () => Promise.reject(new TypeError('Failed to fetch')), 'DAEMON_UNREACHABLE'],
    ]) {
      ({ w, view } = await prepared());
      w.state.queue.push(queued);
      const r = await w.send(copyMsg(view));
      assert.deepEqual(r, { ok: false, code }, label);
      assert.equal('text' in r, false, label + ': no text released');
      assert.equal(w.state.injected.length, 0, label);
    }
  });

  it('the worker never touches the clipboard itself, and CAPTURE_PASTED refuses empty, CR-bearing, malformed and oversized text before any page access', async () => {
    const w = makeWorker();
    w.state.tabs.set(7, { ...TAB });
    const pasted = (over) => ({ type: 'CAPTURE_PASTED', tabId: 7, text: 'x', lineEndingsNormalized: 0, userActivation: true, ...over });
    for (const text of ['', '   \n\t', 'a\r\nb', 'a\rb', 'bad \ud800 surrogate', 'x'.repeat(32769), 42]) {
      assert.deepEqual(await w.send(pasted({ text })), { ok: false, code: 'INVALID_FIELD' }, JSON.stringify(String(text).slice(0, 20)));
    }
    // SW-066: the normalization count must be a plain non-negative integer within the capture bound (it is recorded with the capture)
    for (const n of [-1, 1.5, '2', null, 32769]) assert.deepEqual(await w.send(pasted({ lineEndingsNormalized: n })), { ok: false, code: 'INVALID_FIELD' }, String(n));
    assert.deepEqual(await w.send({ type: 'CAPTURE_PASTED', tabId: 7, text: 'x', userActivation: true }), { ok: false, code: 'INVALID_FIELD' }, 'the count is required, never defaulted');
    assert.deepEqual(await w.send(pasted({ text: 'ok', userActivation: false })), { ok: false, code: 'NO_USER_ACTION' });
    assert.equal(w.state.injected.length, 0, 'nothing reached a page');
    // accepted: exact bytes (Markdown, Unicode, whitespace kept), bound to the granted tab's document; the page's selection is ignored
    const MD = '# Title\n\n- item `code`\n\n```js\nconst é = "世界 🚀";\n```\n  trailing  ';
    w.state.scriptQueue.push(page({ result: { ok: false, code: 'EMPTY_SELECTION', text: undefined } }));
    const r = await w.send(pasted({ text: MD, lineEndingsNormalized: 3 }));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.view.lineEndingsNormalized, 3, 'the disclosed normalization count travels with the capture');
    assert.equal(r.view.text, MD); assert.equal(r.view.sha256, sha(MD)); assert.equal(r.view.fidelity, 'PASTED_PLAIN_TEXT'); assert.equal(r.view.source, TAB.url);
    // without the toolbar grant on that tab Chrome withholds its URL: refused, nothing injected
    w.state.tabs.set(8, { ...TAB, id: 8, url: undefined });
    assert.deepEqual(await w.send(pasted({ tabId: 8 })), { ok: false, code: 'TAB_ACCESS_NOT_GRANTED' });
    // the worker source names no clipboard API at all (the panel alone writes it, on the user's click)
    assert.equal(/navigator\.clipboard|clipboardData|execCommand/.test(fs.readFileSync(path.join(ext, 'src', 'background', 'secureWorker.ts'), 'utf8')), false);
  });

  it('keeps the whole insert-failure detail: the restore verdict first, then the page diag, within the note limit (the 120-char limit used to drop it all)', async () => {
    const { w, view } = await prepared();
    w.state.queue.push(returnOk(FINAL, {}, 200));
    const diag = 'S=SETTLE E=1234567 O=1234567 F=1234567 X=NONASCII C=NONASCII D=1A2B3C4D.811C9DC5 P=1 R=0';
    assert.ok(`DRAFT_NOT_RESTORED_CHECK_COMPOSER ${diag}`.length > 120, 'this note is longer than the old limit, which dropped the note entirely');
    w.state.scriptQueue.push([{ frameId: 0, documentId: 'DOC-1', result: { ok: false, code: 'READBACK_MISMATCH', restored: false, diag } }]);
    const r = await w.send(insertMsg(view));
    assert.deepEqual(r, { ok: false, code: 'READBACK_MISMATCH' });
    assert.equal(globalThis.__lastDiag.note, `DRAFT_NOT_RESTORED_CHECK_COMPOSER ${diag}`);
    assert.match(globalThis.__lastDiag.action, /Copy Result/);
  });
});
