import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { RETURN_PAGE_TEXT, CRLF_PAGE_TEXT, startReturnPageServer } from '../fixtures/b05ReturnPage.mjs';

/**
 * SW-058 probe (named .probe.mjs: NOT part of npm test; run explicitly after `npm run build`):
 *   node --test tests/vertical/b05-secure-return.probe.mjs
 *
 * GATE A (server): the REAL compiled startSecureDaemon runs in its own OS process through the TEST-OWNED bootstrap tests/fixtures/b04SecureStartupFixture.mjs
 * (unchanged), with a digest-pinned deterministic Node fixture CLI (tests/fixtures/b05SecureReturnFixture.mjs) under the RESTRICTED_LOW_INTEGRITY Job
 * supervisor. A completed run's reported final text becomes an immutable, digest-checked snapshot behind POST /v1/runs/:runId/return. The daemon process is
 * then SIGKILLed mid-run and a DIFFERENT process serves the same snapshot from the same private ledger.
 * GATE B (browser): project-local headless Chromium 141, the SECURE extension built with ONE extra test origin, a synthetic ChatGPT-LIKE page with a textarea
 * composer. Capture -> dispatch -> operator approval -> completed run -> Prepare Return -> preview -> Insert as a DRAFT into the ORIGINAL composer only.
 * Programmatic selection and Playwright clicks are AUTOMATED_TEST_GESTUREs, not a physical gesture. The panel is an extension page, NOT the native side panel.
 * Nothing here is chatgpt.com, a real model, a real CLI, or the real site's editor.
 *
 * SW-060: set B05_COMPOSITION=production to run the SAME gates through the PRODUCTION composition: tests/fixtures/b06ProductionStartupFixture.mjs injects no launcher,
 * catalog or prompt cap, and the operator PROVISIONS the benign reference operations through the real console command before anything can run. Without it the
 * test-owned seam of tests/fixtures/b04SecureStartupFixture.mjs is used (the SW-058 behaviour).
 */

const root = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw058');
const DATA_PARENT = path.join(root, '.switchyard-data', 'sw058');
const FIXTURE_SRC = path.join(root, 'tests', 'fixtures', 'b05SecureReturnFixture.mjs');
const PRODUCTION = process.env.B05_COMPOSITION === 'production';
const BOOTSTRAP = path.join(root, 'tests', 'fixtures', PRODUCTION ? 'b06ProductionStartupFixture.mjs' : 'b04SecureStartupFixture.mjs');
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = path.join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = path.join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const P = 'plugin.sw058';
const P2 = 'plugin.sw058s'; // production composition: the stall reference operation is its own provisioned plugin (one operation per plugin)
const pluginFor = (op) => (PRODUCTION && op === 'op.stall' ? P2 : P);
const PROJECT = 'project.sw058';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => crypto.randomBytes(6).toString('hex');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const importDist = (rel) => import(pathToFileURL(path.join(root, 'apps', 'daemon', 'dist', ...rel.split('/'))).href);

const EXPECTED = RETURN_PAGE_TEXT + '\n'; // the fixture CLI reports the prompt it received followed by ONE deliberate trailing LF
const EXPECTED_SHA = sha(Buffer.from(EXPECTED, 'utf8'));

let run, wt, ctmp, fx, native, dataRoot, cfgFile, fixture, gitExe, dbFile, port, built, aclResult;
const procs = new Set();
const secrets = { bearer: undefined, approvalCodes: [], pairCodes: [] };
const SHARED = {}; // state handed from GATE A (daemon B, run ids) to GATE B

const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const rawQuery = (sql, ...args) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...args).map((r) => ({ ...r })); } finally { db.close(); } };
const rawExec = (fn) => { const db = new DatabaseSync(dbFile); db.exec('PRAGMA busy_timeout=5000'); try { return fn(db); } finally { db.close(); } };
const events = (runId) => rawQuery('SELECT sequence_no n, state s, reason r FROM run_events WHERE run_id=? ORDER BY sequence_no', runId);
const stateOf = (runId) => rawQuery('SELECT lifecycle_state s FROM run_intents WHERE run_id=?', runId)[0]?.s;
const launches = () => rawQuery('SELECT COUNT(*) n FROM run_launches')[0].n;
const returnRows = () => rawQuery('SELECT COUNT(*) n FROM return_snapshots')[0].n;
const freePort = () => new Promise((resolve) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });

function startDaemon(label) {
  const child = spawn(process.execPath, [BOOTSTRAP, cfgFile], { cwd: root, windowsHide: true, shell: false, stdio: ['pipe', 'pipe', 'pipe'], env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp, TMPDIR: ctmp, PATH: process.env.PATH } });
  procs.add(child);
  const lines = []; const waiters = []; let buf = ''; let stderr = '';
  child.stdout.on('data', (d) => {
    buf += d.toString('utf8');
    let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1); lines.push(l); for (const w of [...waiters]) if (w.re.test(l)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(l); } }
  });
  child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
  const exited = new Promise((r) => child.once('exit', (code, sig) => r({ code, sig })));
  const waitLine = (re, ms = 40000) => {
    const hit = lines.find((l) => re.test(l)); if (hit) return Promise.resolve(hit);
    return new Promise((resolve, reject) => { const w = { re, resolve }; waiters.push(w); setTimeout(() => { const k = waiters.indexOf(w); if (k >= 0) { waiters.splice(k, 1); reject(new Error(`${label}: timeout waiting for ${re} (lines: ${lines.join(' | ').slice(0, 300)}; stderr: ${stderr.slice(0, 200)})`)); } }, ms); });
  };
  const send = async (line) => { const before = lines.length; child.stdin.write(line + '\n'); const end = Date.now() + 90000; while (Date.now() < end) { const fresh = lines.slice(before).find((l) => /^(PAIR|GRANT|REVOKE|APPROVE|ERR|BYE|PROVISION |DISABLE)/.test(l)); if (fresh) return fresh; await sleep(40); } throw new Error(`${label}: no console answer to "${line.split(' ')[0]}"`); };
  return { child, lines, waitLine, send, exited, pid: child.pid };
}

async function call(method, urlPath, { origin, token, body } = {}) {
  const headers = {};
  if (origin) headers.origin = origin;
  if (token) headers.authorization = 'Bearer ' + token;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`http://127.0.0.1:${port}${urlPath}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const raw = await res.text(); let json; try { json = JSON.parse(raw); } catch { json = undefined; }
  return { status: res.status, json, raw, headers: res.headers };
}
const prepBody = (operationId, prompt) => ({ schemaVersion: 1, requestId: 'req.' + rid(), projectId: PROJECT, pluginId: pluginFor(operationId), operationId, idempotencyKey: 'idem.' + rid(), params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
const status = (who, runId) => call('POST', `/v1/runs/${runId}/status`, { origin: who.origin, token: who.token, body: { schemaVersion: 1 } });
async function pollState(who, runId, terminal, ms = 60000) {
  const seen = []; const end = Date.now() + ms;
  while (Date.now() < end) { const s = await status(who, runId); assert.equal(s.status, 200, JSON.stringify(s)); if (seen.at(-1) !== s.json.lifecycleState) seen.push(s.json.lifecycleState); if (terminal.includes(s.json.lifecycleState)) return seen; await sleep(80); }
  throw new Error('timeout ' + terminal + ' seen=' + seen);
}
const TERMINAL = ['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'];
async function approveVia(d, who, runId) {
  const l = await d.send(`approve ${runId}`);
  const m = /^APPROVE approval-id=(\S+) code=(\S+) expires=/.exec(l);
  assert.ok(m, l); secrets.approvalCodes.push(m[2]);
  return call('POST', `/v1/runs/${runId}/approve`, { origin: who.origin, token: who.token, body: { schemaVersion: 1, approvalId: m[1], approvalCode: m[2] } });
}
async function pairDirect(d, extId) {
  const l = await d.send(`pair ${extId}`);
  const m = /^PAIR challenge-id=(\S+) code=(\S+) expires=/.exec(l); assert.ok(m, l); secrets.pairCodes.push(m[2]);
  const origin = `chrome-extension://${extId}`;
  const r = await call('POST', '/v1/pairing/complete', { origin, body: { schemaVersion: 1, challengeId: m[1], code: m[2] } });
  assert.equal(r.status, 200, JSON.stringify(r));
  secrets.bearer = secrets.bearer ?? r.json.bearerToken;
  return { principalId: r.json.principalId, token: r.json.bearerToken, origin };
}
const returnCall = (who, runId, over = {}) => call('POST', `/v1/runs/${runId}/return`, { origin: who.origin, token: who.token, body: { schemaVersion: 1 }, ...over });
async function completedRun(d, who, prompt, op = 'op.stdin') {
  const pr = await call('POST', '/v1/runs/prepare', { origin: who.origin, token: who.token, body: prepBody(op, prompt) });
  assert.equal(pr.status, 202, JSON.stringify(pr));
  assert.equal((await approveVia(d, who, pr.json.runId)).status, 200);
  const seen = await pollState(who, pr.json.runId, TERMINAL);
  assert.equal(seen.at(-1), 'COMPLETED', seen.join('>'));
  return pr.json.runId;
}

/** PRODUCTION composition only: refusal matrix, then the real provisioning of the two benign reference operations through the attended console. */
const NODE_ARG = () => fs.realpathSync.native(process.execPath).split(' ').join('%20');
async function consoleList(d) {
  const before = d.lines.length; d.child.stdin.write('provisioned\n');
  const end = Date.now() + 15000;
  while (Date.now() < end) { const i = d.lines.findIndex((l, k) => k >= before && /^PROVISIONED COUNT=/.test(l)); if (i >= 0) return d.lines.slice(before, i + 1).filter((l) => /^PROVISIONED/.test(l)); await sleep(40); }
  throw new Error('no list answer');
}
async function provisionThroughConsole(d) {
  assert.deepEqual(await consoleList(d), ['PROVISIONED COUNT=0'], 'nothing is provisioned at first start: the daemon can launch nothing');
  const node = NODE_ARG(); const script = fixture;
  const bad = [
    [`provision plugin.x op.x no-such-profile ${node} ${script}`, 'PROVISION ERR PROFILE_UNKNOWN'],
    [`provision plugin.x op.x reference-script-stdin node.exe ${script}`, 'ERR BAD_ARGUMENT'],
    [`provision plugin.x op.x reference-script-stdin ${node}%2Fx ${script}`, 'ERR BAD_ARGUMENT'],
    [`provision plugin.x op.x reference-script-stdin ${node} ${script}\\..\\x.mjs`, 'ERR BAD_ARGUMENT'],
    [`provision plugin.x op.x reference-script-stdin C:\\Windows\\System32\\notepad.exe ${script}`, 'PROVISION ERR EXECUTABLE_REFUSED'],
    [`provision plugin.x op.x reference-script-stdin ${node}`, 'PROVISION ERR ARGUMENT_INVALID'],
    [`provision plugin.x op.x reference-script-stdin ${node} ${script}.missing`, 'PROVISION ERR REGISTRATION_REFUSED'],
    [`provision plugin.x op.x codex-exec-readonly-stdin ${node}`, 'PROVISION ERR EXECUTABLE_REFUSED'],
  ];
  for (const [cmd, expect] of bad) assert.equal(await d.send(cmd), expect, cmd);
  assert.deepEqual(await consoleList(d), ['PROVISIONED COUNT=0'], 'no refused request left anything behind');
  const ok = await d.send(`provision ${P} op.stdin reference-script-stdin ${node} ${script}`);
  assert.match(ok, /^PROVISION OK exe-sha256=[0-9a-f]{64} manifest=[0-9a-f]{16} /, ok);
  assert.equal(await d.send(`provision ${P} op.stdin reference-script-stdin ${node} ${script}`), 'PROVISION ERR ALREADY_PROVISIONED');
  assert.match(await d.send(`provision ${P2} op.stall reference-script-stall ${node} ${script}`), /^PROVISION OK /);
  const list = await consoleList(d);
  assert.equal(list.at(-1), 'PROVISIONED COUNT=2'); assert.ok(list.slice(0, 2).every((l) => /enabled=1/.test(l)), list.join(' | '));
  assert.equal(rawQuery('SELECT COUNT(*) n FROM provisioned_operations')[0].n, 2);
}

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(fs.existsSync(path.join(SCRATCH, '.sw058-owner')), 'task-owned SW-058 scratch root must exist');
  run = path.join(SCRATCH, 'rb-' + rid());
  fs.mkdirSync(run);
  fs.writeFileSync(path.join(run, '.sw058-owner'), 'owned by b05-secure-return.probe.mjs\n', { flag: 'wx' });
  [wt, ctmp, fx, native] = ['wt', 'ctmp', 'fx', 'native'].map((n) => path.join(run, n));
  for (const d of [wt, ctmp, fx, native]) fs.mkdirSync(d);
  gitExe = execFileSync(path.join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  gitIn(wt, 'init', '-q'); fs.writeFileSync(path.join(wt, 'README.txt'), 'SW-058 disposable project\n'); gitIn(wt, 'add', 'README.txt');
  gitIn(wt, '-c', 'user.name=sw058', '-c', 'user.email=sw058@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L');
  ic(fx, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  fixture = path.join(fx, 'b05SecureReturnFixture.mjs'); fs.copyFileSync(FIXTURE_SRC, fixture);
  const { buildSupervisor, verifyBuild } = await import(pathToFileURL(path.join(root, 'apps', 'daemon', 'src', 'runtime', 'windows', 'buildSupervisor.mjs')).href);
  buildSupervisor({ outDir: native });
  built = verifyBuild(native, false);
  const { assertOrInitializePrivateDataRoot } = await importDist('bootstrap/privateDataRoot.js');
  assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: DATA_PARENT });
  dataRoot = path.join(DATA_PARENT, 'run-' + rid());
  aclResult = assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot });
  dbFile = path.join(dataRoot, 'secure-ledger.db');
  port = await freePort();
  cfgFile = path.join(run, 'bootstrap-config.json');
  fs.writeFileSync(cfgFile, JSON.stringify({ devSmokeProfiles: PRODUCTION, root, dataRoot, port, pluginId: P, fixture, ctmp, stallTag: 'stallR', gitExe, helperPath: built.helperPath, helperSha256: built.helperSha256, approvedProject: { projectId: PROJECT, root: wt } }));
});

after(async () => {
  for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  await sleep(800);
  if (run && fs.existsSync(path.join(run, '.sw058-owner'))) fs.rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
  if (dataRoot && dataRoot.startsWith(DATA_PARENT + path.sep)) fs.rmSync(dataRoot, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
  try { if (fs.existsSync(DATA_PARENT) && fs.readdirSync(DATA_PARENT).length === 0) fs.rmdirSync(DATA_PARENT); } catch { /* not empty / busy */ }
});

// ======================================================================================================================================
// GATE A: server snapshot and return contract against the real startSecureDaemon process, including a hard stop and a DIFFERENT process
// ======================================================================================================================================
describe('SW-058 GATE A: immutable final-text snapshot over real HTTP, real SQLite, a restricted fixture run, and a daemon restart', () => {
  const S = SHARED;

  it('private data root: fresh exact-ACL child of .switchyard-data; the existing secure-ledger.db is not touched', () => {
    assert.equal(aclResult.verified, true); assert.equal(aclResult.verification.method, 'DACL_EXACT_SET_USER_AND_SYSTEM');
    S.realLedger = fs.existsSync(path.join(root, '.switchyard-data', 'secure-ledger.db')) ? fs.statSync(path.join(root, '.switchyard-data', 'secure-ledger.db')).mtimeMs : null;
  });

  it('process A: READY from the real factory; two principals pair through the real operator console; grants go to the first only', { timeout: 120000 }, async () => {
    S.A = startDaemon('A');
    const ready = await S.A.waitLine(/^READY port=/);
    assert.match(ready, new RegExp(`^READY port=${port} pid=${S.A.pid} recovered=0${PRODUCTION ? ' provisioned=0 invalidated=0' : ''}$`));
    if (PRODUCTION) await provisionThroughConsole(S.A);
    S.p1 = await pairDirect(S.A, 'a'.repeat(32)); S.p2 = await pairDirect(S.A, 'b'.repeat(32));
    for (const o of ['op.stdin', 'op.stall']) assert.match(await S.A.send(`grant ${S.p1.principalId} ${pluginFor(o)} ${o}`), /^GRANT OK expires=/);
    assert.equal(returnRows(), 0);
  });

  it('A2: a COMPLETED run yields exactly its reported final text: Unicode, tabs, newlines, leading/trailing spaces, literal code fence and a trailing LF; digest and bytes match an independent computation', { timeout: 120000 }, async () => {
    S.t1 = await completedRun(S.A, S.p1, RETURN_PAGE_TEXT);
    assert.equal(returnRows(), 0, 'a completed run does not create a return snapshot by itself');
    const evBefore = events(S.t1); const launchesBefore = launches();
    const r = await returnCall(S.p1, S.t1);
    assert.equal(r.status, 201, r.raw);
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.deepEqual(Object.keys(r.json).sort(), ['bytes', 'createdAt', 'duplicate', 'provenance', 'returnId', 'runId', 'schemaVersion', 'sha256', 'text']);
    assert.equal(r.json.text, EXPECTED, 'no trim, no newline change, no Unicode normalisation');
    assert.equal(r.json.sha256, EXPECTED_SHA); assert.equal(r.json.bytes, Buffer.byteLength(EXPECTED, 'utf8')); assert.equal(r.json.duplicate, false);
    assert.equal(r.json.provenance, 'RUN_FINAL_MESSAGE_AGENT_REPORTED'); assert.equal(r.json.runId, S.t1);
    assert.ok(EXPECTED.startsWith('  Return me') && EXPECTED.endsWith('trailing spaces   \n') && EXPECTED.includes('```js') && EXPECTED.includes('\t') && EXPECTED.includes('世'));
    S.ret1 = r.json;
    const row = rawQuery('SELECT return_id, run_id, principal_id, project_id, text_sha256, text_bytes, text_content FROM return_snapshots')[0];
    assert.deepEqual(row, { return_id: r.json.returnId, run_id: S.t1, principal_id: S.p1.principalId, project_id: PROJECT, text_sha256: EXPECTED_SHA, text_bytes: Buffer.byteLength(EXPECTED, 'utf8'), text_content: EXPECTED });
    assert.deepEqual(events(S.t1), evBefore, 'preparing a return changes no lifecycle event'); assert.equal(launches(), launchesBefore, 'and starts no process');
    const again = await returnCall(S.p1, S.t1);
    assert.equal(again.status, 200); assert.equal(again.json.duplicate, true); assert.equal(again.json.returnId, S.ret1.returnId); assert.equal(again.json.text, EXPECTED); assert.equal(returnRows(), 1);
  });

  it('A4: authentication, origin, ownership and shape refusals leak nothing and create nothing', async () => {
    const rows = returnRows(); const lc = launches();
    assert.equal((await call('POST', `/v1/runs/${S.t1}/return`, { origin: S.p1.origin, body: { schemaVersion: 1 } })).status, 401, 'no bearer');
    assert.equal((await call('POST', `/v1/runs/${S.t1}/return`, { token: S.p1.token, body: { schemaVersion: 1 } })).status, 403, 'no Origin');
    assert.equal((await returnCall(S.p1, S.t1, { origin: S.p2.origin })).status, 403, 'bearer used from another extension origin');
    assert.equal((await returnCall(S.p1, S.t1, { token: S.p1.token + 'x' })).status, 401, 'altered bearer');
    const foreign = await returnCall(S.p2, S.t1); const unknown = await returnCall(S.p2, 'run.does-not-exist');
    assert.equal(foreign.status, 404); assert.equal(foreign.raw, unknown.raw, 'a foreign run and an unknown run are byte-identical');
    assert.equal(foreign.raw.includes('Return me'), false);
    assert.equal((await returnCall(S.p1, S.t1, { body: { schemaVersion: 1, text: 'x' } })).status, 400);
    assert.equal((await returnCall(S.p1, S.t1, { body: { schemaVersion: 2 } })).status, 400);
    assert.equal((await returnCall(S.p1, S.t1, { body: undefined })).status, 400);
    assert.equal((await call('GET', `/v1/runs/${S.t1}/return`, { origin: S.p1.origin, token: S.p1.token })).status, 404, 'there is no GET form');
    assert.equal(returnRows(), rows); assert.equal(launches(), lc);
  });

  it('A4: runs that are not cleanly COMPLETED are never returnable: awaiting approval, cancelled, running, cancelled while running', { timeout: 150000 }, async () => {
    const rows = returnRows();
    const expectRefused = async (runId, label) => { const r = await returnCall(S.p1, runId); assert.equal(r.status, 409, label + ' ' + r.raw); assert.deepEqual(r.json, { error: { code: 'RETURN_NOT_AVAILABLE' } }, label); };
    const awaiting = (await call('POST', '/v1/runs/prepare', { origin: S.p1.origin, token: S.p1.token, body: prepBody('op.stdin', 'never approved') })).json.runId;
    await expectRefused(awaiting, 'awaiting approval');
    const cancelled = (await call('POST', '/v1/runs/prepare', { origin: S.p1.origin, token: S.p1.token, body: prepBody('op.stdin', 'cancel me before approval') })).json.runId;
    assert.equal((await call('POST', `/v1/runs/${cancelled}/cancel`, { origin: S.p1.origin, token: S.p1.token, body: { schemaVersion: 1, reason: 'no' } })).status, 200);
    await expectRefused(cancelled, 'cancelled before approval');
    const stall = (await call('POST', '/v1/runs/prepare', { origin: S.p1.origin, token: S.p1.token, body: prepBody('op.stall', 'stall until cancelled') })).json.runId;
    assert.equal((await approveVia(S.A, S.p1, stall)).status, 200);
    const end = Date.now() + 30000; while (Date.now() < end && !['STARTING', 'RUNNING'].includes(stateOf(stall))) await sleep(100);
    assert.ok(['STARTING', 'RUNNING'].includes(stateOf(stall)));
    await expectRefused(stall, 'running');
    assert.equal((await call('POST', `/v1/runs/${stall}/cancel`, { origin: S.p1.origin, token: S.p1.token, body: { schemaVersion: 1, reason: 'stop' } })).status, 202);
    assert.equal((await pollState(S.p1, stall, TERMINAL)).at(-1), 'CANCELLED');
    await expectRefused(stall, 'cancelled while running');
    assert.equal(returnRows(), rows, 'no snapshot was created for any of them');
  });

  it('A4: final text over 16384 UTF-8 bytes (counted in bytes) and text the parser had to truncate are refused with no snapshot and no text in the answer', { timeout: 150000 }, async () => {
    const rows = returnRows();
    const cjk = '世'.repeat(6000); // 6001 characters but 18001 bytes with the trailing LF
    const big = await completedRun(S.A, S.p1, cjk);
    const trunc = await completedRun(S.A, S.p1, 'x'.repeat(9000)); // 9001 characters: the driver bounds the message at 8192 and marks it truncated
    for (const [id, label] of [[big, 'over the byte cap'], [trunc, 'truncated by the parser']]) {
      const r = await returnCall(S.p1, id); assert.equal(r.status, 409, label); assert.deepEqual(r.json, { error: { code: 'RETURN_NOT_AVAILABLE' } }, label); assert.equal(r.raw.includes('xxxx') || r.raw.includes('世'), false);
    }
    assert.equal(returnRows(), rows);
    assert.equal(rawQuery('SELECT payload_json p FROM run_output_events WHERE run_id=? AND event_kind=?', trunc, 'agent_message')[0].p.includes('"truncated":true'), true, 'the truncation really happened and was recorded');
  });

  it('A4: a revoked grant refuses the return even for the owner; re-granting restores the same snapshot', async () => {
    assert.match(await S.A.send(`revoke ${S.p1.principalId} ${P} op.stdin`), /^REVOKE OK count=1/);
    const denied = await returnCall(S.p1, S.t1); assert.equal(denied.status, 403); assert.deepEqual(denied.json, { error: { code: 'GRANT_DENIED' } });
    assert.match(await S.A.send(`grant ${S.p1.principalId} ${P} op.stdin`), /^GRANT OK/);
    const back = await returnCall(S.p1, S.t1); assert.equal(back.status, 200); assert.equal(back.json.returnId, S.ret1.returnId); assert.equal(back.json.text, EXPECTED);
  });

  it('A4: a tampered stored snapshot is a conflict: the bytes are never returned, never rewritten', { timeout: 120000 }, async () => {
    const t2 = await completedRun(S.A, S.p1, 'second run for the tamper test');
    const ok = await returnCall(S.p1, t2); assert.equal(ok.status, 201);
    rawExec((db) => { db.exec('DROP TRIGGER return_snapshots_no_update'); db.prepare('UPDATE return_snapshots SET text_content = ? WHERE run_id = ?').run('TAMPERED CONTENT', t2); });
    const r = await returnCall(S.p1, t2);
    assert.equal(r.status, 409); assert.deepEqual(r.json, { error: { code: 'RETURN_CONFLICT' } }); assert.equal(r.raw.includes('TAMPERED'), false);
    assert.equal(rawQuery('SELECT text_content t FROM return_snapshots WHERE run_id=?', t2)[0].t, 'TAMPERED CONTENT', 'the ledger did not overwrite it');
    // restore the immutability trigger the test removed (the table still holds the tampered row for this run only)
    rawExec((db) => db.exec("CREATE TRIGGER return_snapshots_no_update BEFORE UPDATE ON return_snapshots BEGIN SELECT RAISE(ABORT, 'RETURN_SNAPSHOT_IMMUTABLE'); END;"));
    S.t2 = t2;
  });

  it('A3: process A is SIGKILLed while a run is executing; a DIFFERENT process B on the same port and ledger serves the identical snapshot, marks the crashed run UNKNOWN and returns nothing for it, with no new launch', { timeout: 180000 }, async () => {
    const stall = (await call('POST', '/v1/runs/prepare', { origin: S.p1.origin, token: S.p1.token, body: prepBody('op.stall', 'stall across a crash') })).json.runId; S.crash = stall;
    assert.equal((await approveVia(S.A, S.p1, stall)).status, 200);
    const end = Date.now() + 30000; while (Date.now() < end && stateOf(stall) !== 'STARTING') await sleep(100);
    assert.equal(stateOf(stall), 'STARTING');
    const t1Events = events(S.t1); const launchesBefore = launches(); S.pidA = S.A.pid;
    S.A.child.kill('SIGKILL');
    assert.notEqual(await Promise.race([S.A.exited, sleep(15000).then(() => 'TIMEOUT')]), 'TIMEOUT');
    await sleep(2500);
    S.B = startDaemon('B');
    assert.match(await S.B.waitLine(/^READY port=/), new RegExp(`^READY port=${port} pid=${S.B.pid} recovered=1${PRODUCTION ? ' provisioned=2 invalidated=0' : ''}$`));
    assert.notEqual(S.B.pid, S.pidA);
    assert.equal((await status(S.p1, stall)).json.lifecycleState, 'UNKNOWN');
    const refused = await returnCall(S.p1, stall); assert.equal(refused.status, 409); assert.deepEqual(refused.json, { error: { code: 'RETURN_NOT_AVAILABLE' } });
    const same = await returnCall(S.p1, S.t1);
    assert.equal(same.status, 200); assert.equal(same.json.duplicate, true); assert.equal(same.json.returnId, S.ret1.returnId); assert.equal(same.json.sha256, EXPECTED_SHA); assert.equal(same.json.text, EXPECTED);
    assert.deepEqual(events(S.t1), t1Events, 'the completed run is byte-for-byte unchanged'); assert.equal(launches(), launchesBefore, 'no process was started by the restart or by preparing a return');
    assert.equal(rawQuery('SELECT COUNT(*) n FROM run_launches WHERE run_id=?', S.t1)[0].n, 1);
  });

  it('secret hygiene: no bearer, approval code or pairing code is in the ledger; only the authorized prompt and snapshot hold text', () => {
    const dbBytes = Buffer.concat(['', '-wal', '-shm'].map((s) => (fs.existsSync(dbFile + s) ? fs.readFileSync(dbFile + s) : Buffer.alloc(0))));
    for (const s of [secrets.bearer, ...secrets.approvalCodes, ...secrets.pairCodes]) assert.equal(dbBytes.includes(Buffer.from(s)), false, 'a secret is stored in the clear');
  });
});

// ======================================================================================================================================
// GATE B: real Chromium 141, secure extension, synthetic ChatGPT-like page, the SAME real daemon process B
// ======================================================================================================================================
describe('SW-058 GATE B: capture -> run -> immutable preview -> explicit insert into the ORIGINAL composer only (headless Chromium 141)', () => {
  const B = { get daemon() { return SHARED.B; } };
  let pageServer, pageRequests, pagePort, extDir, profileDir, context, sw, panel, ORIGIN_B, PANEL_URL, pw, principalId;
  const consoleLog = [];
  const baseUrl = (p) => `http://127.0.0.1:${pagePort}${p}`;
  const textOf = (page, id) => page.evaluate((i) => document.getElementById(i).textContent, id);
  const composer = (page) => page.evaluate(() => window.composerValue());
  async function clickAndWait(page, buttonId, ms = 30000) {
    await page.evaluate(() => { document.getElementById('result').textContent = ''; });
    await page.click(`#${buttonId}`);
    await page.waitForFunction(() => document.getElementById('result').textContent !== '', null, { timeout: ms });
    return (await textOf(page, 'result')).split('\n')[0]; // SW-062: line 1 is the stable `FAILED <CODE>` / success line
  }
  async function openPage(p, pick) {
    const page = await context.newPage();
    page.on('console', (m) => consoleLog.push(m.text())); page.on('pageerror', (e) => consoleLog.push(String(e)));
    await page.goto(baseUrl(p), { waitUntil: 'load' });
    if (pick) await page.evaluate((id) => window.pick(id), pick);
    await page.bringToFront();
    return page;
  }
  const sendMsg = (message, page = panel) => page.evaluate((m) => chrome.runtime.sendMessage(m).then((r) => { if (r && r.ok === false) delete r.diag; return r; }), message);
  async function fillTarget() { await panel.fill('#cap-project', PROJECT); await panel.fill('#cap-plugin', P); await panel.fill('#cap-operation', 'op.stdin'); }
  /** capture (action 1) -> dispatch (action 2) -> operator approval (action 3) -> poll to COMPLETED; returns the run id */
  async function depart(page, pick = 'lit') {
    await page.evaluate((id) => window.pick(id), pick); await page.bringToFront();
    assert.match(await clickAndWait(panel, 'capture-btn'), /^CAPTURED /);
    await fillTarget(); await page.bringToFront();
    const d = await clickAndWait(panel, 'dispatch-btn'); assert.match(d, /^run\.\S+ AWAITING_USER_APPROVAL$/, d);
    const runId = d.split(' ')[0];
    const l = await B.daemon.send(`approve ${runId}`); const m = /^APPROVE approval-id=(\S+) code=(\S+) expires=/.exec(l); assert.ok(m, l); secrets.approvalCodes.push(m[2]);
    await panel.fill('#approval-id', m[1]); await panel.fill('#approval-code', m[2]);
    assert.equal(await clickAndWait(panel, 'approve-btn'), `${runId} QUEUED`);
    const end = Date.now() + 90000; let state = '';
    while (Date.now() < end && !TERMINAL.includes(state)) { await sleep(150); state = (await clickAndWait(panel, 'status-btn')).split(' ')[1]; }
    assert.equal(state, 'COMPLETED');
    return runId;
  }
  async function prepareReturn(runId, expectPrefix = 'RETURN_PREPARED ') {
    await panel.fill('#run-id', runId);
    const r = await clickAndWait(panel, 'prepare-return-btn'); assert.ok(r.startsWith(expectPrefix), r); return r;
  }
  const returnIdOnPanel = async () => /^returnId=(\S+)/m.exec(await textOf(panel, 'ret-meta'))?.[1];
  const insertClick = (page) => (page ? page.bringToFront() : Promise.resolve()).then(() => clickAndWait(panel, 'insert-return-btn'));
  /** a fresh departure + prepared return in its own original tab, then `mutate`, then ONE insert click; asserts the refusal and that no composer changed */
  async function refusal(label, { mutate, front = 'page', expect, composerAfter = '', pick = 'lit' }) {
    const page = await openPage('/a', pick);
    try {
      const runId = await depart(page, pick);
      await prepareReturn(runId);
      await sleep(300);
      assert.equal(await composer(page), '', label + ': nothing is inserted by preparing, previewing or waiting');
      const other = await mutate(page, runId);
      const target = front === 'page' ? page : front === 'other' ? other : undefined;
      const result = await insertClick(target);
      assert.equal(result, `FAILED ${expect}`, label);
      if (composerAfter !== undefined && page && !page.isClosed()) assert.equal(await composer(page), composerAfter, label + ': the composer is exactly as it was');
      if (other && !other.isClosed()) { assert.equal(await composer(other), '', label + ': the other tab was never touched'); await other.close(); }
      return runId;
    } finally { if (!page.isClosed()) await page.close(); }
  }

  before(async () => {
    ({ server: pageServer, port: pagePort, requests: pageRequests } = await startReturnPageServer());
    extDir = path.join(run, 'ext-b05'); profileDir = path.join(run, 'profile-b'); fs.mkdirSync(profileDir); fs.mkdirSync(path.join(run, 'cache-b'));
    execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', `--out-dir=${extDir}`, `--capture-test-origin=http://127.0.0.1:${pagePort}`], { windowsHide: true, shell: false, stdio: 'ignore' });
    pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
    const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
    assert.ok(fs.existsSync(exe), 'project-local Chromium must be present (test must not skip)');
    context = await pw.chromium.launchPersistentContext(profileDir, {
      executablePath: exe, headless: false, env: { ...process.env, TEMP: ctmp, TMP: ctmp, TMPDIR: ctmp },
      args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--disk-cache-dir=${path.join(run, 'cache-b')}`, `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
    });
    sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
    const extId = sw.url().split('/')[2];
    ORIGIN_B = `chrome-extension://${extId}`; PANEL_URL = `${ORIGIN_B}/sidepanel/index.html`; B.extId = extId;
    panel = await context.newPage();
    panel.on('console', (m) => consoleLog.push(m.text())); panel.on('pageerror', (e) => consoleLog.push(String(e)));
    await panel.goto(PANEL_URL, { waitUntil: 'load' });
  });

  after(async () => {
    try { await context?.close(); } catch { /* closed */ }
    try { pageServer?.close(); pageServer?.closeAllConnections?.(); } catch { /* closed */ }
    await sleep(500);
  });

  it('builds ONE worker with exactly the B04 permissions and no content script; the manifest is unchanged by B05', async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'nativeMessaging', 'scripting', 'sidePanel']);
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
    assert.equal('content_scripts' in manifest, false);
    assert.deepEqual(fs.readdirSync(extDir).sort(), ['background.js', 'manifest.json', 'sidepanel']);
    assert.equal(context.serviceWorkers().length, 1);
    console.log(`BROWSER=Chrome/141 EXTENSION_ID=${B.extId} NATIVE_SIDE_PANEL_NOT_VERIFIED PHYSICAL_GESTURE_NOT_VERIFIED ACTIVE_TAB_GRANT_NOT_VERIFIED REAL_COMPOSER_NOT_VERIFIED`);
  });


  it('pairs through the panel using the REAL operator console of daemon process B; the operator grants the fixture operation', async () => {
    const l = await B.daemon.send(`pair ${B.extId}`);
    const m = /^PAIR challenge-id=(\S+) code=(\S+) expires=/.exec(l); assert.ok(m, l); secrets.pairCodes.push(m[2]);
    await panel.fill('#port', String(port)); await panel.fill('#challenge-id', m[1]); await panel.fill('#pair-code', m[2]);
    assert.equal(await clickAndWait(panel, 'pair-btn'), `PAIRED 127.0.0.1:${port}`);
    principalId = rawQuery('SELECT principal_id p FROM principals WHERE exact_origin=? AND enabled=1', ORIGIN_B)[0].p;
    assert.match(await B.daemon.send(`grant ${principalId} ${P} op.stdin`), /^GRANT OK/);
  });

  it('B2 THE VERTICAL: capture -> approved restricted run -> immutable preview -> explicit Insert puts EXACTLY the final text in the ORIGINAL composer as an unsubmitted draft; the other tab is untouched', { timeout: 240000 }, async () => {
    const other = await openPage('/b');
    const page = await openPage('/a', 'lit');
    const runId = await depart(page);
    B.mainRun = runId;
    const rowsBefore = rawQuery('SELECT COUNT(*) n FROM return_snapshots')[0].n; const launchesBefore = rawQuery('SELECT COUNT(*) n FROM run_launches')[0].n;
    const prepared = await prepareReturn(runId);
    assert.equal(prepared, `RETURN_PREPARED ${Buffer.byteLength(EXPECTED, 'utf8')} bytes sha256=${EXPECTED_SHA} PREPARED`);
    assert.equal(rawQuery('SELECT COUNT(*) n FROM return_snapshots')[0].n, rowsBefore + 1, 'exactly one snapshot was created by the explicit Prepare click');
    // immutable, inert, read-only preview
    assert.equal(await textOf(panel, 'ret-text'), EXPECTED);
    const meta = await textOf(panel, 'ret-meta');
    assert.ok(meta.includes(`sha256=${EXPECTED_SHA}`) && meta.includes('provenance=RUN_FINAL_MESSAGE_AGENT_REPORTED') && meta.includes('WARNING AGENT_REPORTED_TEXT') && meta.includes('state=PREPARED') && meta.includes(`source=${baseUrl('/a')}`));
    assert.equal(await panel.evaluate(() => document.getElementById('ret-text').children.length), 0, 'literal markup in the text created no element');
    assert.equal(await panel.evaluate(() => document.getElementById('ret-text').isContentEditable), false);
    assert.equal(await panel.evaluate(() => document.title), 'my-centcom control', 'the literal <img onerror> text did not execute in the panel');
    assert.equal(await page.evaluate(() => document.title), 'ChatGPT-like return fixture /a', 'nor in the page');
    // no automatic insertion: preparing, previewing, status polling and waiting never touch a composer
    await sleep(1500);
    assert.equal(await composer(page), ''); assert.equal(await composer(other), '');
    // the explicit second action
    const inserted = await insertClick(page);
    assert.equal(inserted, `INSERTED ${Buffer.byteLength(EXPECTED, 'utf8')} bytes sha256=${EXPECTED_SHA} readback=MATCH NOT_SUBMITTED_BY_EXTENSION`);
    assert.equal(await composer(page), EXPECTED, 'the ORIGINAL composer holds exactly the approved bytes');
    assert.equal(await composer(other), '', 'the other tab (same origin, another conversation) is untouched');
    assert.match(await textOf(panel, 'ret-meta'), /INSERTED readback=MATCH NOT_SUBMITTED_BY_EXTENSION/);
    // a draft only: nothing was submitted, sent, typed or clicked, and the page made no network call
    const log = await page.evaluate(() => window.__log);
    assert.deepEqual([...new Set(log.map((x) => x.split(':')[0]))].sort(), ['input'], 'only input events: ' + JSON.stringify(log));
    for (const bad of ['submit', 'keydown', 'keypress', 'keyup', 'SEND_CLICKED']) assert.equal(log.some((x) => x.startsWith(bad)), false, bad);
    assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
    assert.deepEqual(await other.evaluate(() => window.__log), []);
    assert.ok(pageRequests.every(([method]) => method === 'GET'), 'the pages only ever received GETs: ' + JSON.stringify(pageRequests));
    assert.equal(rawQuery('SELECT COUNT(*) n FROM run_launches')[0].n, launchesBefore, 'returning text started no process');
    // one click, one insertion: a second click is refused and changes nothing
    assert.equal(await insertClick(page), 'FAILED ALREADY_INSERTED');
    assert.equal(await composer(page), EXPECTED);
    await other.close(); await page.close();
  });

  it('B3 REFUSALS (each from a fresh departure): wrong tab, reloaded document, changed URL, non-empty draft, hidden/unsupported/iframe/missing composer, CRLF readback mismatch: the composer is never changed and nothing is reported inserted', { timeout: 600000 }, async () => {
    await refusal('wrong tab: another tab became active', { mutate: async () => openPage('/b'), front: 'other', expect: 'TAB_CHANGED' });
    await refusal('same URL, same text, but a NEW document after reload', { mutate: async (p) => { await p.reload({ waitUntil: 'load' }); }, expect: 'DOCUMENT_CHANGED' });
    await refusal('URL changed inside the same document', { mutate: async (p) => { await p.evaluate(() => history.pushState({}, '', '/a?moved=1')); }, expect: 'TAB_CHANGED' });
    await refusal('navigated away', { mutate: async (p) => { await p.goto(baseUrl('/nav'), { waitUntil: 'load' }); }, expect: 'TAB_CHANGED' });
    await refusal('the user already has a draft: it is never erased', { mutate: async (p) => { await p.evaluate(() => window.typeDraft('my own draft, do not erase')); }, expect: 'COMPOSER_NOT_EMPTY', composerAfter: 'my own draft, do not erase' });
    await refusal('composer is hidden', { mutate: async (p) => { await p.evaluate(() => window.hide()); }, expect: 'COMPOSER_UNAVAILABLE' });
    await refusal('composer is a plaintext-only contenteditable (not a supported editor class)', { mutate: async (p) => { await p.evaluate(() => window.kind('plain')); }, expect: 'COMPOSER_UNSUPPORTED', composerAfter: '' });
    await refusal('rich composer already holds a draft: never erased', { mutate: async (p) => { await p.evaluate(() => window.kind('richdraft')); }, expect: 'COMPOSER_NOT_EMPTY', composerAfter: 'existing draft' });
    await refusal('rich composer is read-only', { mutate: async (p) => { await p.evaluate(() => window.kind('richro')); }, expect: 'COMPOSER_UNAVAILABLE', composerAfter: '' });
    await refusal('two composers match: ambiguous target', { mutate: async (p) => { await p.evaluate(() => window.kind('twin')); }, expect: 'COMPOSER_AMBIGUOUS', composerAfter: '' });
    await refusal('composer exists only inside an iframe', { mutate: async (p) => { await p.evaluate(() => window.kind('frame')); }, expect: 'COMPOSER_UNAVAILABLE', composerAfter: null });
    await refusal('no composer at all', { mutate: async (p) => { await p.evaluate(() => window.kind('none')); }, expect: 'COMPOSER_UNAVAILABLE', composerAfter: null });
    // a final text whose bytes a textarea cannot hold exactly (CR LF is normalised to LF): rolled back, refused, never reported as inserted
    const crlfPage = await openPage('/a', 'crlf');
    try {
      const runId = await depart(crlfPage, 'crlf');
      const prepared = await prepareReturn(runId); assert.ok(prepared.startsWith('RETURN_PREPARED '));
      assert.equal(await textOf(panel, 'ret-text'), 'first line\r\nsecond line\n', 'the snapshot holds the CR LF exactly; the capture itself dropped the final terminator (B04 limit)');
      assert.equal(await insertClick(crlfPage), 'FAILED READBACK_MISMATCH');
      assert.equal(await composer(crlfPage), '', 'the page rolled the draft back to empty');
    } finally { await crlfPage.close(); }
    void CRLF_PAGE_TEXT;
  });

  it('B2b RICH EDITOR CLASS: the same vertical into a ProseMirror-LIKE contenteditable composer: literal text nodes, one block per line, exact readback, nothing submitted, no HTML from the text', { timeout: 240000 }, async () => {
    const page = await openPage('/a', 'lit');
    try {
      await page.evaluate(() => window.kind('rich'));
      const runId = await depart(page);
      await prepareReturn(runId);
      assert.equal(await composer(page), '', 'the empty placeholder block reads as an empty draft');
      const inserted = await insertClick(page);
      assert.equal(inserted, `INSERTED ${Buffer.byteLength(EXPECTED, 'utf8')} bytes sha256=${EXPECTED_SHA} readback=MATCH NOT_SUBMITTED_BY_EXTENSION`);
      assert.equal(await composer(page), EXPECTED, 'blocks joined by LF read back as exactly the approved text');
      const shape = await page.evaluate(() => window.composerHtmlShape());
      assert.deepEqual(shape, { children: Array(EXPECTED.split('\n').length).fill('P'), imgs: 0, nodes: EXPECTED.split('\n').length }, 'one paragraph per line and no element created from the literal <img> text');
      assert.equal(await page.evaluate(() => document.title), 'ChatGPT-like return fixture /a', 'the literal onerror markup did not execute');
      const log = await page.evaluate(() => window.__log);
      for (const bad of ['submit', 'keydown', 'keypress', 'keyup', 'SEND_CLICKED']) assert.equal(log.some((x) => x.startsWith(bad)), false, bad);
      assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
      assert.equal(await insertClick(page), 'FAILED ALREADY_INSERTED');
    } finally { await page.close(); }
  });

  it('B2c SW-061 the OBSERVED chatgpt.com composer DOM (ProseMirror, NO id): inserted through the real extension (isolated world) with exact readback, editor model included, nothing submitted; ambiguity and a rejecting editor refused with the composer restored', { timeout: 300000 }, async () => {
    const page = await openPage('/a', 'lit');
    try {
      await page.evaluate(() => window.kind('pm'));
      assert.equal(await page.evaluate(() => document.querySelectorAll('[id="prompt-textarea"]').length), 0, 'the composer has no id: the former lookup found nothing');
      const runId = await depart(page);
      await prepareReturn(runId);
      assert.equal(await composer(page), '', 'the empty placeholder paragraph reads as an empty draft');
      const inserted = await insertClick(page);
      assert.equal(inserted, `INSERTED ${Buffer.byteLength(EXPECTED, 'utf8')} bytes sha256=${EXPECTED_SHA} readback=MATCH NOT_SUBMITTED_BY_EXTENSION`);
      assert.equal(await composer(page), EXPECTED);
      assert.equal(await page.evaluate(() => window.__pmState()), EXPECTED, 'the editor model holds the exact text');
      assert.equal(await page.evaluate(() => document.querySelector('[data-empty-paragraph="true"]')), null, 'the editor cleared its own empty marker');
      assert.equal(await page.evaluate(() => document.title), 'ChatGPT-like return fixture /a', 'the literal onerror markup did not execute');
      const log = await page.evaluate(() => window.__log);
      for (const bad of ['submit', 'keydown', 'keypress', 'keyup', 'SEND_CLICKED']) assert.equal(log.some((x) => x.startsWith(bad)), false, bad);
      assert.deepEqual(await page.evaluate(() => window.__net), { fetch: 0, xhr: 0, beacon: 0 });
      assert.equal(await insertClick(page), 'FAILED ALREADY_INSERTED');
    } finally { await page.close(); }
    await refusal('two ProseMirror composers: ambiguous, nothing guessed', { mutate: async (p) => { await p.evaluate(() => window.kind('pmtwin')); }, expect: 'COMPOSER_AMBIGUOUS', composerAfter: '' });
    await refusal('an arbitrary contenteditable is not a composer', { mutate: async (p) => { await p.evaluate(() => window.kind('pmbare')); }, expect: 'COMPOSER_UNAVAILABLE', composerAfter: null });
    await refusal('ProseMirror composer already holds a draft: never erased', { mutate: async (p) => { await p.evaluate(() => window.kind('pmdraft')); }, expect: 'COMPOSER_NOT_EMPTY', composerAfter: 'existing draft' });
    await refusal('the editor rejects the inserted text: refused and the empty state is restored', { mutate: async (p) => { await p.evaluate(() => window.kind('pmrevert')); }, expect: 'READBACK_MISMATCH', composerAfter: '' });
  });

  it('B3 REFUSALS at the daemon: revoked grant and tampered snapshot are refused at insert time, even though the preview was already on screen', { timeout: 300000 }, async () => {
    await refusal('operator revoked the grant after Prepare', {
      mutate: async () => { assert.match(await B.daemon.send(`revoke ${principalId} ${P} op.stdin`), /^REVOKE OK count=1/); }, expect: 'GRANT_DENIED',
    });
    assert.match(await B.daemon.send(`grant ${principalId} ${P} op.stdin`), /^GRANT OK/);
    const runId = await refusal('the stored snapshot was tampered with after Prepare', {
      mutate: async (_p, id) => { rawExec((db) => { db.exec('DROP TRIGGER return_snapshots_no_update'); db.prepare('UPDATE return_snapshots SET text_content = ? WHERE run_id = ?').run('TAMPERED', id); db.exec("CREATE TRIGGER return_snapshots_no_update BEFORE UPDATE ON return_snapshots BEGIN SELECT RAISE(ABORT, 'RETURN_SNAPSHOT_IMMUTABLE'); END;"); }); },
      expect: 'RETURN_CONFLICT',
    });
    assert.equal(rawQuery('SELECT text_content t FROM return_snapshots WHERE run_id=?', runId)[0].t, 'TAMPERED');
  });

  it('B3 worker-level: no user action, loose shapes, replacement text, forged senders, an un-dispatched run, simultaneous clicks', { timeout: 240000 }, async () => {
    const page = await openPage('/a', 'lit');
    try {
      const runId = await depart(page);
      await prepareReturn(runId);
      const returnId = await returnIdOnPanel();
      assert.deepEqual(await sendMsg({ type: 'INSERT_RETURN', returnId, userActivation: false }), { ok: false, code: 'NO_USER_ACTION' });
      for (const bad of [{ type: 'INSERT_RETURN', returnId, userActivation: true, text: 'replacement' }, { type: 'INSERT_RETURN', returnId }, { type: 'INSERT_RETURN', returnId: 'ret.x', userActivation: true }, { type: 'PREPARE_RETURN', runId, text: 'x' }]) {
        assert.deepEqual(await sendMsg(bad), { ok: false, code: 'INVALID_FIELD' }, JSON.stringify(bad));
      }
      assert.equal(await page.evaluate(() => typeof (globalThis.chrome && chrome.runtime && chrome.runtime.sendMessage)), 'undefined', 'a web page has no channel to the extension');
      const forged = await context.newPage(); await forged.goto(`${PANEL_URL}?forged=1`, { waitUntil: 'load' });
      for (const m of [{ type: 'PREPARE_RETURN', runId }, { type: 'GET_RETURN' }, { type: 'INSERT_RETURN', returnId, userActivation: true }]) assert.deepEqual(await sendMsg(m, forged), { ok: false, code: 'SENDER_DENIED' });
      await forged.close();
      assert.equal(await composer(page), '');
      await page.bringToFront();
      const both = await Promise.all([sendMsg({ type: 'INSERT_RETURN', returnId, userActivation: true }), sendMsg({ type: 'INSERT_RETURN', returnId, userActivation: true })]);
      assert.deepEqual(both.map((r) => r.ok).sort(), [false, true], JSON.stringify(both));
      assert.ok(['BUSY', 'ALREADY_INSERTED'].includes(both.find((r) => !r.ok).code));
      assert.equal(await composer(page), EXPECTED, 'two simultaneous clicks produced exactly one insertion, not a doubled draft');
      // (a new preparation always discards the held one, so this runs last) a run this worker never dispatched from a captured tab cannot be returned
      assert.deepEqual(await sendMsg({ type: 'PREPARE_RETURN', runId: SHARED.t1 }), { ok: false, code: 'NO_ORIGIN_BINDING' }, 'a run this worker never dispatched from a captured tab cannot be returned');
    } finally { await page.close(); }
  });

  it('B3 worker restart: a restarted service worker holds no return and no origin; insert and prepare fail closed and nothing is inserted', { timeout: 240000 }, async () => {
    const page = await openPage('/a', 'lit');
    try {
      const runId = await depart(page);
      await prepareReturn(runId);
      const returnId = await returnIdOnPanel();
      const cdp = await context.newCDPSession(panel);
      await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers'); await sleep(1000);
      assert.deepEqual(await sendMsg({ type: 'GET_RETURN' }), { ok: true, type: 'NO_RETURN_HELD' });
      assert.deepEqual(await sendMsg({ type: 'INSERT_RETURN', returnId, userActivation: true }), { ok: false, code: 'NO_RETURN' });
      assert.deepEqual(await sendMsg({ type: 'PREPARE_RETURN', runId }), { ok: false, code: 'NOT_PAIRED' });
      assert.equal(await composer(page), '');
    } finally { await page.close(); }
  });

  it('secrets and text: the bearer, approval codes and pairing codes never reach the panel DOM or console; the returned text appears only in the preview and the intended draft; no storage; no visible window', async () => {
    const dom = await panel.evaluate(() => document.documentElement.outerHTML.replace(document.getElementById('cap-text').outerHTML, '').replace(document.getElementById('ret-text').outerHTML, '').replace(document.getElementById('wf-text').outerHTML, '')); // SW-062: + the workflow preview (textContent only)
    const all = JSON.stringify(consoleLog) + dom;
    for (const s of [...secrets.approvalCodes, ...secrets.pairCodes]) assert.equal(all.includes(s), false, 'a secret leaked into the page or console');
    assert.equal(all.includes('Return me exactly'), false, 'the text appears only inside the three preview elements');
    const storage = await panel.evaluate(async () => ({ ls: localStorage.length, ss: sessionStorage.length, cookie: document.cookie, idb: (await indexedDB.databases?.())?.length ?? 0 }));
    assert.deepEqual(storage, { ls: 0, ss: 0, cookie: '', idb: 0 });
    assert.equal((await context.cookies()).length, 0);
    const winScript = `$p='${profileDir.replace(/'/g, "''")}'; @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($p) } | ForEach-Object { $w=0; try { $w=(Get-Process -Id $_.ProcessId -ErrorAction Stop).MainWindowHandle.ToInt64() } catch {}; $w } | Where-Object { $_ -ne 0 }).Count`;
    assert.equal(psq(winScript).trim(), '0', 'headless Chromium owns no visible main window');
  });

  it('cleanup evidence: no task-owned process survives; the pre-existing real ledger file was not modified', async () => {
    try { await context?.close(); } catch { /* closed */ }
    for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
    await sleep(1500);
    const left = psq(`@(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and ($_.CommandLine -like '*cache\\sw058*' -or $_.CommandLine -like '*b04SecureStartupFixture*') }).Count`).trim();
    assert.equal(left, '0');
    const real = path.join(root, '.switchyard-data', 'secure-ledger.db');
    assert.equal(fs.existsSync(real) ? fs.statSync(real).mtimeMs : null, SHARED.realLedger, 'the existing real ledger file mtime is unchanged');
  });
});

// ======================================================================================================================================
// SW-060 PRODUCTION RE-VERIFICATION (only with B05_COMPOSITION=production): restart keeps a valid provision, operator disable is one-way, a changed pinned
// file disables the row at startup and nothing re-enables it automatically.
// ======================================================================================================================================
describe('SW-060 PRODUCTION: restart re-verification, operator disable, tamper', { skip: !PRODUCTION }, () => {
  const T = {};
  const prepareStatus = async (op) => (await call('POST', '/v1/runs/prepare', { origin: SHARED.p1.origin, token: SHARED.p1.token, body: prepBody(op, 'probe only; never approved') })).status;
  const startAndReady = async (label) => { const d = startDaemon(label); procs.add(d.child); const ready = await d.waitLine(/^READY port=/); return { d, ready }; };
  const killAndWait = async (d) => { d.child.kill('SIGKILL'); await Promise.race([d.exited, sleep(15000)]); await sleep(1500); };

  it('C: a restart re-verifies both provisions and keeps them enabled; the operator disables one (one-way); only that one stops being admitted', { timeout: 120000 }, async () => {
    for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
    await sleep(2000);
    const { d, ready } = await startAndReady('C');
    T.C = d;
    assert.match(ready, new RegExp(`^READY port=${port} pid=${d.pid} recovered=0 provisioned=2 invalidated=0$`));
    const list = await consoleList(d); assert.equal(list.at(-1), 'PROVISIONED COUNT=2'); assert.ok(list.slice(0, 2).every((l) => /enabled=1/.test(l)));
    assert.equal(await prepareStatus('op.stdin'), 202); assert.equal(await prepareStatus('op.stall'), 202);
    assert.equal(await d.send(`disable ${P2} op.stall`), 'DISABLE OK (one-way: provision again under a new plugin id after restart)');
    assert.equal(await d.send(`disable ${P2} op.stall`), 'ERR NOT_FOUND', 'a second disable finds nothing to disable');
    assert.equal(await prepareStatus('op.stall'), 403, 'the disabled operation is no longer admitted although the grant row still exists');
    assert.equal(await prepareStatus('op.stdin'), 202, 'the other provision is unaffected');
    const after = await consoleList(d);
    assert.ok(after.some((l) => l.startsWith(`PROVISIONED ${P2} op.stall`) && /enabled=0 .*reason=DISABLED_BY_OPERATOR/.test(l)), after.join(' | '));
  });

  it('D: after the pinned script changes by one appended line, the next startup finds the digest mismatch, disables the row permanently and admits nothing', { timeout: 120000 }, async () => {
    await killAndWait(T.C);
    fs.appendFileSync(fixture, '\n// tampered after provisioning\n');
    const { d, ready } = await startAndReady('D');
    T.D = d;
    assert.match(ready, new RegExp(`^READY port=${port} pid=${d.pid} recovered=0 provisioned=0 invalidated=1$`));
    assert.equal(await d.waitLine(/^INVALIDATED /), `INVALIDATED ${P}/op.stdin`);
    const list = await consoleList(d);
    assert.ok(list.some((l) => l.startsWith(`PROVISIONED ${P} op.stdin`) && /enabled=0 .*reason=RECHECK_FAILED_AT_STARTUP/.test(l)), list.join(' | '));
    assert.equal(await prepareStatus('op.stdin'), 403);
    assert.match(await d.send(`grant ${SHARED.p1.principalId} ${P} op.stdin`), /^ERR OPERATION_NOT_VERIFIED/, 'the operator cannot even grant an operation that failed its recheck');
  });

  it('E: restoring the original bytes does NOT re-enable the row: re-verification is never automatic', { timeout: 120000 }, async () => {
    await killAndWait(T.D);
    fs.copyFileSync(FIXTURE_SRC, fixture);
    const { d, ready } = await startAndReady('E');
    assert.match(ready, new RegExp(`^READY port=${port} pid=${d.pid} recovered=0 provisioned=0 invalidated=0$`));
    const list = await consoleList(d);
    assert.ok(list.every((l) => l.startsWith('PROVISIONED COUNT') || /enabled=0/.test(l)), list.join(' | '));
    assert.equal(await prepareStatus('op.stdin'), 403);
    for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  });
});

// SW-061: a NORMAL start (no dev-smoke flag) offers only the production profiles; the benign reference operations cannot be provisioned, and a row that uses one is
// invalidated if the daemon is later started without the flag.
describe('SW-061 PRODUCTION: reference profiles are dev-smoke only', { skip: !PRODUCTION }, () => {
  it('F: a start without the dev-smoke flag refuses the reference profiles with PROFILE_UNKNOWN and provisions nothing', { timeout: 120000 }, async () => {
    for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
    await sleep(2000);
    const base = JSON.parse(fs.readFileSync(cfgFile, 'utf8'));
    const cfgNo = path.join(run, 'bootstrap-config-nodev.json');
    fs.writeFileSync(cfgNo, JSON.stringify({ ...base, devSmokeProfiles: false }));
    const saved = cfgFile; cfgFile = cfgNo;
    let d; try { d = startDaemon('F'); } finally { cfgFile = saved; }
    assert.match(await d.waitLine(/^READY port=/), new RegExp(`^READY port=${port} pid=${d.pid} recovered=0 provisioned=0 invalidated=0$`));
    const before = rawQuery('SELECT COUNT(*) n FROM provisioned_operations')[0].n;
    for (const profile of ['reference-script-stdin', 'reference-script-stall']) {
      assert.equal(await d.send(`provision plugin.norm op.norm ${profile} ${NODE_ARG()} ${fixture}`), 'PROVISION ERR PROFILE_UNKNOWN', profile);
    }
    assert.equal(rawQuery('SELECT COUNT(*) n FROM provisioned_operations')[0].n, before, 'nothing was provisioned');
    d.child.kill('SIGKILL');
  });
});
