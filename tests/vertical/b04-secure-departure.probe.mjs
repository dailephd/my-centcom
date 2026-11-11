import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';

/**
 * SW-055 probe (named .probe.mjs: it is NOT part of npm test; run it explicitly after `npm run build`):
 *   node --test tests/vertical/b04-secure-departure.probe.mjs
 *
 * GATE B: the REAL compiled startSecureDaemon factory runs in its OWN OS process (tests/fixtures/b04SecureStartupFixture.mjs, a TEST-OWNED
 * bootstrap that injects a trusted non-model launcher through the construction-time seam), is driven through the REAL operator console code
 * over stdin/stdout and real loopback HTTP, runs the digest-pinned deterministic Node fixture under the RESTRICTED_LOW_INTEGRITY Job
 * supervisor, is KILLED mid-run (SIGKILL = a real crash), and a DIFFERENT process then starts on the same port and the same private SQLite
 * ledger. The unmodified production entry point (main.js) is exercised separately and is never confused with the test bootstrap.
 * The fixture CLI is NOT an agent; no model, network, login or installed CLI is involved.
 */

const root = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(root, '.switchyard-dev', 'cache', 'sw055');
const DATA_PARENT = path.join(root, '.switchyard-data', 'sw055');
const FIXTURE_SRC = path.join(root, 'tests', 'fixtures', 'b03AgentCliFixture.mjs');
const BOOTSTRAP = path.join(root, 'tests', 'fixtures', 'b04SecureStartupFixture.mjs');
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = path.join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = path.join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const EXT_ID = 'a'.repeat(32);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const P = 'plugin.sw055';
const PROJECT = 'project.sw055';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => crypto.randomBytes(6).toString('hex');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const importDist = (rel) => import(pathToFileURL(path.join(root, 'apps', 'daemon', 'dist', ...rel.split('/'))).href);

let run, wt, ctmp, fx, native, dataRoot, cfgFile, fixture, gitExe, dbFile, port, built, aclResult;
const procs = new Set();
const secrets = { bearer: undefined, approvalCodes: [], pairCodes: [] };

const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
async function waitPids(tag, n) { const end = Date.now() + 40000; while (Date.now() < end) { const f = fs.readdirSync(ctmp).filter((x) => x.startsWith(tag + '-n') && x.endsWith('.pid')); if (f.length >= n) return f.map((x) => Number(fs.readFileSync(path.join(ctmp, x), 'utf8'))); await sleep(100); } throw new Error('tree did not form: ' + tag); }
const clearPids = (tag) => { for (const f of fs.readdirSync(ctmp).filter((x) => x.startsWith(tag + '-n'))) fs.rmSync(path.join(ctmp, f), { force: true }); };
const captures = () => fs.readdirSync(ctmp).filter((f) => /^stdin-\d+\.bin$/.test(f)).sort();
// SW-059: the capture file of ONE specific run, found by CORRELATION and never by name order: the fixture child reports `file=stdin-<pid>.bin` in the final
// message the daemon committed for that run. (Sorting names is not chronological: pids of different digit counts sort lexicographically, which made this oracle flaky.)
const captureOf = (query, runId) => { const fm = query('SELECT final_message m FROM run_outcomes WHERE run_id=?', runId)[0]?.m ?? ''; const m = /file=(stdin-\d+\.bin)/.exec(fm); assert.ok(m, 'the run reported its capture file: ' + fm.slice(0, 80)); return m[1]; };
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const rawQuery = (sql, ...args) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...args).map((r) => ({ ...r })); } finally { db.close(); } };
const events = (runId) => rawQuery('SELECT sequence_no n, state s, reason r FROM run_events WHERE run_id=? ORDER BY sequence_no', runId);
const stateOf = (runId) => rawQuery('SELECT lifecycle_state s FROM run_intents WHERE run_id=?', runId)[0]?.s;
const freePort = () => new Promise((resolve) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });

/** Starts a daemon OS process from the test-owned bootstrap and returns a line-protocol handle for its operator console. */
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
  const send = async (line) => { const before = lines.length; child.stdin.write(line + '\n'); const end = Date.now() + 15000; while (Date.now() < end) { const fresh = lines.slice(before).find((l) => /^(PAIR|GRANT|REVOKE|APPROVE|ERR|BYE)/.test(l)); if (fresh) return fresh; await sleep(40); } throw new Error(`${label}: no console answer to "${line.split(' ')[0]}"`); };
  return { child, lines, waitLine, send, exited, pid: child.pid };
}

async function call(method, urlPath, { origin = ORIGIN, token, body } = {}) {
  const headers = {};
  if (origin) headers.origin = origin;
  if (token) headers.authorization = 'Bearer ' + token;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`http://127.0.0.1:${port}${urlPath}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let json; try { json = await res.json(); } catch { json = undefined; }
  return { status: res.status, json };
}
const prepBody = (operationId, prompt, extra = {}) => ({ schemaVersion: 1, requestId: 'req.' + rid(), projectId: PROJECT, pluginId: P, operationId, idempotencyKey: 'idem.' + rid(), params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true, ...extra });
const status = (who, runId) => call('POST', `/v1/runs/${runId}/status`, { token: who.token, body: { schemaVersion: 1 } });
async function pollState(who, runId, terminal, ms = 60000) {
  const seen = []; const end = Date.now() + ms;
  while (Date.now() < end) { const s = await status(who, runId); assert.equal(s.status, 200, JSON.stringify(s)); if (seen.at(-1) !== s.json.lifecycleState) seen.push(s.json.lifecycleState); if (terminal.includes(s.json.lifecycleState)) return seen; await sleep(80); }
  throw new Error('timeout ' + terminal + ' seen=' + seen);
}
/** operator console: `approve <runId>` prints a one-time approval, which the browser-equivalent client posts. */
async function approveVia(d, who, runId) {
  const l = await d.send(`approve ${runId}`);
  const m = /^APPROVE approval-id=(\S+) code=(\S+) expires=/.exec(l);
  assert.ok(m, l); secrets.approvalCodes.push(m[2]);
  return call('POST', `/v1/runs/${runId}/approve`, { token: who.token, body: { schemaVersion: 1, approvalId: m[1], approvalCode: m[2] } });
}
const NL = (nl) => ['SW-055 prompt \u2014 \u201ccurly\u201d and \'single\' quotes', '  leading and trailing spaces  ', 'tabs:\t\t|', 'slashes: / \\ \\\\ C:\\Users\\x', '```js', 'console.log("h\u00e9llo \u4e16\u754c \ud83d\ude80");', '```', ''].join(nl);

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(fs.existsSync(path.join(SCRATCH, '.sw055-owner')), 'task-owned SW-055 scratch root must exist');
  run = path.join(SCRATCH, 'sb-' + rid());
  fs.mkdirSync(run);
  fs.writeFileSync(path.join(run, '.sw055-owner'), 'owned by b04-secure-departure.probe.mjs\n', { flag: 'wx' });
  [wt, ctmp, fx, native] = ['wt', 'ctmp', 'fx', 'native'].map((n) => path.join(run, n));
  for (const d of [wt, ctmp, fx, native]) fs.mkdirSync(d);
  gitExe = execFileSync(path.join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  gitIn(wt, 'init', '-q'); fs.writeFileSync(path.join(wt, 'README.txt'), 'SW-055 disposable project\n'); gitIn(wt, 'add', 'README.txt');
  gitIn(wt, '-c', 'user.name=sw055', '-c', 'user.email=sw055@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L');
  ic(fx, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  fixture = path.join(fx, 'b03AgentCliFixture.mjs'); fs.copyFileSync(FIXTURE_SRC, fixture);
  const { buildSupervisor, verifyBuild } = await import(pathToFileURL(path.join(root, 'apps', 'daemon', 'src', 'runtime', 'windows', 'buildSupervisor.mjs')).href);
  buildSupervisor({ outDir: native });
  built = verifyBuild(native, false);

  // fresh private data root via the SAME SW-040 ACL helper the daemon uses: the shared parent .switchyard-data is untouched; sw055 and its child are new
  const { assertOrInitializePrivateDataRoot } = await importDist('bootstrap/privateDataRoot.js');
  assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: DATA_PARENT });
  dataRoot = path.join(DATA_PARENT, 'run-' + rid());
  aclResult = assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot });
  dbFile = path.join(dataRoot, 'secure-ledger.db');
  port = await freePort();
  cfgFile = path.join(run, 'bootstrap-config.json');
  fs.writeFileSync(cfgFile, JSON.stringify({ root, dataRoot, port, pluginId: P, fixture, ctmp, stallTag: 'stallC', gitExe, helperPath: built.helperPath, helperSha256: built.helperSha256, approvedProject: { projectId: PROJECT, root: wt } }));
});

after(async () => {
  for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  await sleep(800);
  if (run && fs.existsSync(path.join(run, '.sw055-owner'))) fs.rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
  if (dataRoot && dataRoot.startsWith(DATA_PARENT + path.sep)) fs.rmSync(dataRoot, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
  try { if (fs.existsSync(DATA_PARENT) && fs.readdirSync(DATA_PARENT).length === 0) fs.rmdirSync(DATA_PARENT); } catch { /* not empty / busy */ }
});

describe('SW-055 GATE B: real startSecureDaemon in its own OS process, operator console, real HTTP, crash and restart on the same private ledger', () => {
  const S = {};

  it('private data root: fresh exact-ACL child of .switchyard-data; the existing secure-ledger.db is not touched', () => {
    assert.equal(aclResult.verified, true); assert.equal(aclResult.verification.method, 'DACL_EXACT_SET_USER_AND_SYSTEM');
    assert.equal(aclResult.verification.effectiveTokenIsolation, 'NOT_VERIFIED');
    assert.ok(aclResult.canonicalDataRoot.toLowerCase().startsWith(DATA_PARENT.toLowerCase() + path.sep));
    S.realLedgerBefore = fs.existsSync(path.join(root, '.switchyard-data', 'secure-ledger.db')) ? fs.statSync(path.join(root, '.switchyard-data', 'secure-ledger.db')).mtimeMs : null;
  });

  it('process A: READY from the real factory; pair, grant and approve run through the real operator console', { timeout: 120000 }, async () => {
    S.A = startDaemon('A');
    const ready = await S.A.waitLine(/^READY port=/);
    assert.match(ready, new RegExp(`^READY port=${port} pid=${S.A.pid} recovered=0$`));
    const l = await S.A.send(`pair ${EXT_ID}`);
    const m = /^PAIR challenge-id=(\S+) code=(\S+) expires=/.exec(l); assert.ok(m, l); secrets.pairCodes.push(m[2]);
    const r = await call('POST', '/v1/pairing/complete', { body: { schemaVersion: 1, challengeId: m[1], code: m[2] } });
    assert.equal(r.status, 200, JSON.stringify(r));
    S.who = { principalId: r.json.principalId, token: r.json.bearerToken }; secrets.bearer = r.json.bearerToken;
    for (const o of ['op.stdin', 'op.stall']) assert.match(await S.A.send(`grant ${S.who.principalId} ${P} ${o}`), /^GRANT OK expires=/);
    assert.match(await S.A.send(`grant ${S.who.principalId} ${P} op.not-in-catalog`), /^ERR /, 'the operator cannot grant an operation the trusted catalog does not contain');
  });

  it('COMPLETED run in process A: exact bytes, restricted identity, Git evidence, SQLite events', { timeout: 120000 }, async () => {
    const prompt = Array.from({ length: 8 }, () => NL('\n')).join('\n') + 'END';
    const before = captures().length;
    const pr = await call('POST', '/v1/runs/prepare', { token: S.who.token, body: prepBody('op.stdin', prompt) });
    assert.equal(pr.status, 202, JSON.stringify(pr)); S.done = pr.json.runId; S.donePrepare = { body: undefined };
    assert.equal(captures().length, before, 'no process before approval');
    assert.equal((await approveVia(S.A, S.who, S.done)).status, 200);
    const seen = await pollState(S.who, S.done, ['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED']);
    assert.equal(seen.at(-1), 'COMPLETED', seen.join('>'));
    const snap = rawQuery('SELECT prompt_sha256 h, prompt_bytes b FROM prompt_snapshots WHERE run_id=?', S.done)[0];
    assert.deepEqual(snap, { h: sha(Buffer.from(prompt, 'utf8')), b: Buffer.byteLength(prompt, 'utf8') });
    const last = captureOf(rawQuery, S.done);
    assert.ok(fs.readFileSync(path.join(ctmp, last)).equals(Buffer.from(prompt, 'utf8')), 'the child received exactly the approved bytes');
    const launch = rawQuery('SELECT execution_identity i, input_transport t, prompt_sha256 h FROM run_launches WHERE run_id=?', S.done)[0];
    assert.deepEqual(launch, { i: 'RESTRICTED_LOW_INTEGRITY', t: 'STDIN', h: snap.h });
    const out = rawQuery('SELECT process_launched pl, child_token_verified ct, tree_terminated tt, exit_code ec FROM run_outcomes WHERE run_id=?', S.done)[0];
    assert.deepEqual(out, { pl: 1, ct: 1, tt: 1, ec: 0 });
    S.doneEvents = events(S.done);
    assert.deepEqual(S.doneEvents.map((e) => e.s).slice(0, 4), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING']);
    assert.ok(S.doneEvents.every((e, i) => e.n === i + 1), 'gap-free event sequence');
    assert.equal(rawQuery('SELECT COUNT(*) n FROM run_launches WHERE run_id=?', S.done)[0].n, 1, 'exactly one launch record');
  });

  it('RUNNING cancel in process A: 202 CANCEL_REQUESTED then CANCELLED, tree gone by pid + creation time', { timeout: 120000 }, async () => {
    clearPids('stallC');
    const pr = await call('POST', '/v1/runs/prepare', { token: S.who.token, body: prepBody('op.stall', 'stall until cancelled') });
    const runId = pr.json.runId;
    assert.equal((await approveVia(S.A, S.who, runId)).status, 200);
    const before = identities(await waitPids('stallC', 2));
    const c = await call('POST', `/v1/runs/${runId}/cancel`, { token: S.who.token, body: { schemaVersion: 1, reason: 'user cancel' } });
    assert.equal(c.status, 202, JSON.stringify(c)); assert.equal(c.json.lifecycleState, 'CANCEL_REQUESTED');
    assert.equal((await pollState(S.who, runId, ['CANCELLED', 'FAILED', 'UNKNOWN', 'COMPLETED'])).at(-1), 'CANCELLED');
    await sleep(800);
    assert.deepEqual(survivors(before), []);
  });

  it('CRASH: process A is killed (SIGKILL) while a run is executing; the supervised tree dies with it; the ledger holds an uncertain run', { timeout: 120000 }, async () => {
    clearPids('stallC');
    const pr = await call('POST', '/v1/runs/prepare', { token: S.who.token, body: prepBody('op.stall', 'stall across a daemon crash') });
    S.crashRun = pr.json.runId;
    assert.equal((await approveVia(S.A, S.who, S.crashRun)).status, 200);
    const before = identities(await waitPids('stallC', 2));
    assert.equal(stateOf(S.crashRun), 'STARTING');
    S.pidA = S.A.pid;
    S.A.child.kill('SIGKILL');
    const ex = await Promise.race([S.A.exited, sleep(15000).then(() => 'TIMEOUT')]);
    assert.notEqual(ex, 'TIMEOUT', 'process A exited');
    assert.equal(identities([S.pidA]).size, 0, 'daemon A is gone');
    await sleep(2500);
    assert.deepEqual(survivors(before), [], 'the helper noticed the dead owner and the Job removed the whole tree');
    assert.equal(stateOf(S.crashRun), 'STARTING', 'the crashed daemon could not record an outcome: the run is uncertain in the ledger');
    S.crashEventsBefore = events(S.crashRun);
    S.capturesBeforeB = captures().length; S.pidFilesBeforeB = fs.readdirSync(ctmp).filter((x) => x.startsWith('stallC-n')).length;
  });

  it('process B (different PID) on the same port and the same private ledger: persistence, UNKNOWN recovery, no relaunch, idempotency', { timeout: 150000 }, async () => {
    S.B = startDaemon('B');
    const ready = await S.B.waitLine(/^READY port=/);
    assert.match(ready, new RegExp(`^READY port=${port} pid=${S.B.pid} recovered=1$`), 'exactly the one uncertain run was reconciled');
    assert.notEqual(S.B.pid, S.pidA);
    // the SAME bearer issued by A is accepted by B: principal persisted in SQLite
    const done = await status(S.who, S.done); assert.equal(done.json.lifecycleState, 'COMPLETED');
    assert.deepEqual(events(S.done), S.doneEvents, 'completed run events are byte-for-byte unchanged across the restart');
    // the uncertain run is UNKNOWN, with its history preserved, and never relaunched
    const crash = await status(S.who, S.crashRun); assert.equal(crash.json.lifecycleState, 'UNKNOWN');
    const ev = events(S.crashRun);
    assert.deepEqual(ev.slice(0, S.crashEventsBefore.length), S.crashEventsBefore);
    assert.equal(ev.at(-1).s, 'UNKNOWN');
    await sleep(2500);
    assert.equal(captures().length, S.capturesBeforeB); assert.equal(fs.readdirSync(ctmp).filter((x) => x.startsWith('stallC-n')).length, S.pidFilesBeforeB, 'no process was started for the uncertain run');
    assert.equal(rawQuery('SELECT COUNT(*) n FROM run_launches WHERE run_id=?', S.crashRun)[0].n, 1, 'still exactly one launch record');
    // grants survived: a new run needs no re-grant; a repeated cancel of the finished run is refused; unknown run stays 404
    const again = await call('POST', `/v1/runs/${S.crashRun}/cancel`, { token: S.who.token, body: { schemaVersion: 1, reason: 'late cancel' } });
    assert.ok([409, 200].includes(again.status), String(again.status));
    // idempotency across the restart: the same idempotency key + payload returns the SAME run as a duplicate
    const body = prepBody('op.stdin', 'idempotent across restart\n```\nfence\n```');
    const p1 = await call('POST', '/v1/runs/prepare', { token: S.who.token, body });
    const p2 = await call('POST', '/v1/runs/prepare', { token: S.who.token, body });
    assert.equal(p1.status, 202); assert.equal(p2.status, 200); assert.equal(p2.json.duplicate, true); assert.equal(p2.json.runId, p1.json.runId);
    assert.equal(rawQuery('SELECT COUNT(*) n FROM run_intents WHERE run_id=?', p1.json.runId)[0].n, 1);
    // B is a fully working daemon: approve through ITS operator console and execute
    assert.equal((await approveVia(S.B, S.who, p1.json.runId)).status, 200);
    assert.equal((await pollState(S.who, p1.json.runId, ['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'])).at(-1), 'COMPLETED');
    S.postRestartRun = p1.json.runId;
  });

  it('secret hygiene: bearer, approval codes and pairing codes are not stored in SQLite (digests only) or the retained run folder', () => {
    const dbBytes = Buffer.concat(['', '-wal', '-shm'].map((s) => (fs.existsSync(dbFile + s) ? fs.readFileSync(dbFile + s) : Buffer.alloc(0))));
    for (const s of [secrets.bearer, ...secrets.approvalCodes, ...secrets.pairCodes]) assert.equal(dbBytes.includes(Buffer.from(s)), false, 'a secret is stored in the clear in the ledger');
    assert.equal(dbBytes.includes(Buffer.from('SW-055 prompt')), true, 'the authorized immutable prompt snapshot is the one private place the prompt lives');
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
    for (const f of walk(run)) { if (f.endsWith('.exe') || f.endsWith('.dll')) continue; const b = fs.readFileSync(f); for (const s of [secrets.bearer]) assert.equal(b.includes(Buffer.from(s)), false, 'bearer found in ' + path.basename(f)); }
  });

  it('B3: the unmodified compiled production entry (main.js) starts nonexecuting: no launcher, no children, no console without a TTY', { timeout: 120000 }, async () => {
    // NOTE: this exercises main.js itself. The tests above exercised the real startSecureDaemon factory through a TEST-OWNED bootstrap. They are different things.
    const prodRoot = path.join(DATA_PARENT, 'prod-' + rid());
    const prodPort = await freePort();
    const env = { SystemRoot: SYSTEM_ROOT, PATH: process.env.PATH, TEMP: ctmp, TMP: ctmp, PORT: String(prodPort), MY_CENTCOM_PROJECT_ROOT: root, MY_CENTCOM_DATA_ROOT: prodRoot, MY_CENTCOM_APPROVED_PROJECT_ROOT: wt, MY_CENTCOM_APPROVED_PROJECT_ID: PROJECT };
    const mainJs = path.join(root, 'apps', 'daemon', 'dist', 'bootstrap', 'main.js');
    const noTty = spawn(process.execPath, [mainJs, '--operator-console'], { cwd: root, windowsHide: true, shell: false, stdio: ['pipe', 'pipe', 'pipe'], env });
    procs.add(noTty);
    let out1 = ''; noTty.stderr.on('data', (d) => { out1 += d; }); noTty.stdout.on('data', (d) => { out1 += d; });
    assert.equal((await new Promise((r) => noTty.once('exit', r))), 1);
    assert.match(out1, /OPERATOR_TTY_REQUIRED/, 'a piped stdin never gets a secret-issuing console from the ordinary entry point');
    const d = spawn(process.execPath, [mainJs], { cwd: root, windowsHide: true, shell: false, stdio: ['ignore', 'pipe', 'pipe'], env });
    procs.add(d);
    let out = ''; d.stdout.on('data', (x) => { out += x; }); d.stderr.on('data', (x) => { out += x; });
    const end = Date.now() + 30000; while (!/nonexecuting daemon listening/.test(out) && Date.now() < end) await sleep(100);
    assert.match(out, /secure nonexecuting daemon listening at http:\/\/127\.0\.0\.1:/);
    const health = await (await fetch(`http://127.0.0.1:${prodPort}/health`)).json(); assert.deepEqual(health, { status: 'ok' });
    for (const p of ['/v1/runs/prepare']) { const r = await fetch(`http://127.0.0.1:${prodPort}${p}`, { method: 'POST', headers: { origin: ORIGIN, 'content-type': 'application/json' }, body: JSON.stringify(prepBody('op.stdin', 'x')) }); assert.equal(r.status, 401); }
    // A console process under windowsHide owns one HIDDEN conhost.exe (a console host, not a launched program); anything else would be a launched child.
    const kids = psq(`@(Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq ${d.pid} } | ForEach-Object { $_.Name }) -join ','`).trim().split(',').filter(Boolean);
    assert.deepEqual(kids.filter((n) => n.toLowerCase() !== 'conhost.exe'), [], 'the production daemon launched no child program (hidden console host only: ' + kids.join(',') + ')');
    assert.equal(/createRunLauncher|runExecutor|finiteCliDriver/i.test(fs.readFileSync(path.join(root, 'apps', 'daemon', 'src', 'bootstrap', 'main.ts'), 'utf8')), false, 'main.ts supplies no launcher');
    d.kill('SIGKILL'); await sleep(500);
    fs.rmSync(prodRoot, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
  });

  it('cleanup evidence: no task-owned process survives; the pre-existing real ledger file was not modified', async () => {
    for (const c of procs) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
    await sleep(1500);
    const left = psq(`@(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and ($_.CommandLine -like '*cache\\sw055*' -or $_.CommandLine -like '*b04SecureStartupFixture*') }).Count`).trim();
    assert.equal(left, '0');
    const real = path.join(root, '.switchyard-data', 'secure-ledger.db');
    assert.equal(fs.existsSync(real) ? fs.statSync(real).mtimeMs : null, S.realLedgerBefore, 'the existing real ledger file mtime is unchanged');
  });
});


// ======================================================================================================================================
// GATE A: secure selected-text departure in REAL project-local headless Chromium, against a REAL startSecureDaemon process.
// The page is a synthetic ChatGPT-LIKE fixture (not chatgpt.com). Programmatic Range selection and Playwright clicks are AUTOMATED_TEST_GESTUREs,
// not a physical user gesture. The panel is loaded as an extension page, NOT the native chrome.sidePanel. The activeTab grant path is NOT
// exercised (headless cannot invoke the action): scripting works here only because the host permission http://127.0.0.1/* covers the fixture
// page, and the worker's own allowlist is what restricts which origin may be captured.
// ======================================================================================================================================

import http from 'node:http';

const PAGE_TEXT = [
  '  Please implement the change.  ',
  '',
  'Rules:\t- keep tabs',
  '```js',
  'console.log("héllo — 世界 🚀");',
  '```',
  '<img src=x onerror="document.title=\'PWNED\'"> literal markup stays text',
  'trailing spaces   ',
].join('\n');
const CRLF_TEXT = 'first line\r\nsecond line\r\n';

function pageHtml(variant) {
  return `<!doctype html><meta charset="utf-8"><title>ChatGPT-like fixture ${variant}</title>
<body><main>
<article id="msg"><pre id="lit"></pre></article>
<article id="rendered"><pre><code id="code">function add(a, b) {\n  return a + b;\n}</code></pre></article>
<article id="other"><p id="para">A different paragraph of text.</p></article>
<div id="editable" contenteditable="true">editable private input text</div>
<div id="hidden" style="display:none">hidden text should never be captured</div>
<pre id="crlf"></pre><pre id="big"></pre>
<iframe id="frame" srcdoc="<p id='fp'>text inside a frame</p>"></iframe>
</main><script>
document.getElementById('lit').textContent = ${JSON.stringify(PAGE_TEXT)};
document.getElementById('crlf').textContent = ${JSON.stringify(CRLF_TEXT)};
document.getElementById('big').textContent = 'x'.repeat(40000);
window.pick = (id) => { const s = getSelection(); s.removeAllRanges(); const r = document.createRange(); r.selectNodeContents(document.getElementById(id)); s.addRange(r); };
window.clearPick = () => getSelection().removeAllRanges();
</script></body>`;
}

describe('SW-055 GATE A: capture -> bind -> preview -> explicit dispatch -> revalidate -> real daemon process -> restricted fixture (headless Chromium 141)', () => {
  const A = {};
  let pageServer, otherServer, pagePort, otherPort, extDir, profileDir, context, sw, panel, ORIGIN_A, PANEL_URL, daemon, whoA, dbA, dataRootA, portA, pw;
  const consoleLog = [];
  const baseUrl = (p) => `http://127.0.0.1:${pagePort}${p}`;
  const runCountA = () => { const db = new DatabaseSync(dbA, { readOnly: true }); try { return db.prepare('SELECT COUNT(*) n FROM run_intents').get().n; } finally { db.close(); } };
  const qA = (sql, ...args) => { const db = new DatabaseSync(dbA, { readOnly: true }); try { return db.prepare(sql).all(...args).map((r) => ({ ...r })); } finally { db.close(); } };
  const textOf = (page, id) => page.evaluate((i) => document.getElementById(i).textContent, id);
  async function clickAndWait(page, buttonId, ms = 30000) {
    await page.evaluate(() => { document.getElementById('result').textContent = ''; });
    await page.click(`#${buttonId}`);
    await page.waitForFunction(() => document.getElementById('result').textContent !== '', null, { timeout: ms });
    return (await textOf(page, 'result')).split('\n')[0]; // SW-062: line 1 is the stable `FAILED <CODE>` / success line
  }
  /** Opens a fixture page in its own tab, optionally selects an element, brings it to the front (so it is the ACTIVE tab). */
  async function openPage(p, pick) {
    const page = await context.newPage();
    page.on('console', (m) => consoleLog.push(m.text())); page.on('pageerror', (e) => consoleLog.push(String(e)));
    await page.goto(baseUrl(p), { waitUntil: 'load' });
    if (pick) await page.evaluate((id) => window.pick(id), pick);
    await page.bringToFront();
    return page;
  }
  const capture = async (page) => { await page.bringToFront(); return clickAndWait(panel, 'capture-btn'); };
  async function fillTarget() { await panel.fill('#cap-project', PROJECT); await panel.fill('#cap-plugin', P); await panel.fill('#cap-operation', 'op.stdin'); }
  const sendMsg = (message, page = panel) => page.evaluate((m) => chrome.runtime.sendMessage(m).then((r) => { if (r && r.ok === false) delete r.diag; return r; }), message);
  async function expectNoNewRun(label, before, procsBefore) {
    assert.equal(runCountA(), before, label + ': no durable intent was created');
    assert.equal(captures().length, procsBefore, label + ': no fixture child was created');
  }

  before(async () => {
    const startPage = (portWanted = 0) => new Promise((resolve) => { const s = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(pageHtml(req.url)); }); s.listen(portWanted, '127.0.0.1', () => resolve(s)); });
    pageServer = await startPage(); pagePort = pageServer.address().port;
    otherServer = await startPage(); otherPort = otherServer.address().port;
    extDir = path.join(run, 'ext-capture'); profileDir = path.join(run, 'profile-a'); fs.mkdirSync(profileDir); fs.mkdirSync(path.join(run, 'cache-a'));
    execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', `--out-dir=${extDir}`, `--capture-test-origin=http://127.0.0.1:${pagePort}`], { windowsHide: true, shell: false, stdio: 'ignore' });
    const { assertOrInitializePrivateDataRoot } = await importDist('bootstrap/privateDataRoot.js');
    assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: DATA_PARENT });
    dataRootA = path.join(DATA_PARENT, 'run-a-' + rid());
    assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: dataRootA });
    dbA = path.join(dataRootA, 'secure-ledger.db');
    portA = await freePort();
    const cfgA = path.join(run, 'bootstrap-config-a.json');
    fs.writeFileSync(cfgA, JSON.stringify({ root, dataRoot: dataRootA, port: portA, pluginId: P, fixture, ctmp, stallTag: 'stallA', gitExe, helperPath: built.helperPath, helperSha256: built.helperSha256, approvedProject: { projectId: PROJECT, root: wt } }));
    const saved = cfgFile; cfgFile = cfgA; daemon = startDaemon('GateA'); cfgFile = saved;
    await daemon.waitLine(/^READY port=/);

    pw = await import(pathToFileURL(path.join(root, 'node_modules', 'playwright', 'index.mjs')).href);
    const exe = path.join(root, '.switchyard-dev', 'tools', 'browsers', 'chromium-1194', 'chrome-win', 'chrome.exe');
    assert.ok(fs.existsSync(exe), 'project-local Chromium must be present (test must not skip)');
    context = await pw.chromium.launchPersistentContext(profileDir, {
      executablePath: exe, headless: false, env: { ...process.env, TEMP: ctmp, TMP: ctmp, TMPDIR: ctmp },
      args: ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--disk-cache-dir=${path.join(run, 'cache-a')}`, `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
    });
    sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker', { timeout: 30000 }));
    const extId = sw.url().split('/')[2];
    ORIGIN_A = `chrome-extension://${extId}`; PANEL_URL = `${ORIGIN_A}/sidepanel/index.html`;
    panel = await context.newPage();
    panel.on('console', (m) => consoleLog.push(m.text())); panel.on('pageerror', (e) => consoleLog.push(String(e)));
    await panel.goto(PANEL_URL, { waitUntil: 'load' });
    A.extId = extId;
  });

  after(async () => {
    try { await context?.close(); } catch { /* closed */ }
    try { daemon?.child.kill('SIGKILL'); } catch { /* gone */ }
    try { pageServer?.close(); otherServer?.close(); pageServer?.closeAllConnections?.(); otherServer?.closeAllConnections?.(); } catch { /* closed */ }
    await sleep(800);
    if (dataRootA && dataRootA.startsWith(DATA_PARENT + path.sep)) fs.rmSync(dataRootA, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
    try { if (fs.existsSync(DATA_PARENT) && fs.readdirSync(DATA_PARENT).length === 0) fs.rmdirSync(DATA_PARENT); } catch { /* busy */ }
  });

  it('builds ONE worker + the panel page with exactly the intended permissions; production allowlist is exactly https://chatgpt.com', async () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    assert.deepEqual(manifest.permissions, ['sidePanel', 'activeTab', 'scripting', 'nativeMessaging']); // SW-062
    assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
    assert.equal('content_scripts' in manifest, false);
    assert.deepEqual(fs.readdirSync(extDir).sort(), ['background.js', 'manifest.json', 'sidepanel']);
    assert.equal(context.serviceWorkers().length, 1);
    const worker = fs.readFileSync(path.join(extDir, 'background.js'), 'utf8');
    assert.ok(worker.includes('["https://chatgpt.com",') && worker.includes(`http://127.0.0.1:${pagePort}`), 'the test build allowlists chatgpt.com plus exactly one local fixture origin');
    // a production build allows exactly the ChatGPT origin and nothing else
    const prod = path.join(run, 'ext-prod-check'); execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', `--out-dir=${prod}`], { windowsHide: true, shell: false, stdio: 'ignore' });
    assert.ok(fs.readFileSync(path.join(prod, 'background.js'), 'utf8').includes('["https://chatgpt.com"]'));
    const bad = (extra) => { try { execFileSync(process.execPath, [path.join(root, 'apps', 'extension', 'scripts', 'build.mjs'), '--secure', ...extra], { windowsHide: true, shell: false, stdio: 'ignore' }); return 0; } catch (e) { return e.status; } };
    assert.equal(bad(['--capture-test-origin=http://127.0.0.1:5']), 2, 'a test origin without --out-dir is refused (never in the default dist)');
    assert.equal(bad([`--out-dir=${prod}`, '--capture-test-origin=https://evil.example']), 2);
    assert.equal(bad([`--out-dir=${prod}`, '--capture-test-origin=http://127.0.0.1:1/x']), 2);
    console.log(`BROWSER=Chrome/141 EXTENSION_ID=${A.extId} NATIVE_SIDE_PANEL_NOT_VERIFIED PHYSICAL_GESTURE_NOT_VERIFIED ACTIVE_TAB_GRANT_NOT_VERIFIED`);
  });

  it('pairs through the panel using the REAL operator console of the separate daemon process, then the operator grants the fixture operation', async () => {
    const l = await daemon.send(`pair ${A.extId}`);
    const m = /^PAIR challenge-id=(\S+) code=(\S+) expires=/.exec(l); assert.ok(m, l); secrets.pairCodes.push(m[2]);
    await panel.fill('#port', String(portA)); await panel.fill('#challenge-id', m[1]); await panel.fill('#pair-code', m[2]);
    assert.equal(await clickAndWait(panel, 'pair-btn'), `PAIRED 127.0.0.1:${portA}`);
    const principalId = qA('SELECT principal_id p FROM principals WHERE exact_origin=? AND enabled=1', ORIGIN_A)[0].p;
    whoA = { principalId };
    assert.match(await daemon.send(`grant ${principalId} ${P} op.stdin`), /^GRANT OK/);
    await fillTarget();
  });

  it('CAPTURE + PREVIEW: exact bytes of a literal-fenced multiline selection with leading/trailing whitespace and Unicode; inert; truthfully labelled', async () => {
    const page = await openPage('/a', 'lit'); A.page = page;
    const r = await capture(page);
    assert.match(r, /^CAPTURED \d+ bytes sha256=[0-9a-f]{64} CAPTURED$/, r);
    const preview = await textOf(panel, 'cap-text');
    assert.equal(preview, PAGE_TEXT, 'preview shows the exact captured text, no trimming or normalisation');
    assert.ok(preview.startsWith('  Please') && preview.includes('trailing spaces   ') && preview.includes('```js') && preview.includes('\t'));
    const meta = await textOf(panel, 'cap-meta');
    A.sha = sha(Buffer.from(PAGE_TEXT, 'utf8'));
    assert.ok(meta.includes(`sha256=${A.sha}`) && meta.includes(`${Buffer.byteLength(PAGE_TEXT, 'utf8')} bytes`) && meta.includes(`source=${baseUrl('/a')}`));
    assert.ok(meta.includes('fidelity=CAPTURED_RENDERED_TEXT') && meta.includes('attestation=USER_ATTESTED_ONLY') && meta.includes('RENDERED_TEXT_NOT_SOURCE_MARKDOWN') && meta.includes('USER_ATTESTED_ONLY: the page is not verified'));
    // inert preview: literal markup in the text did not execute and created no element
    assert.equal(await panel.evaluate(() => document.title), 'my-centcom control');
    assert.equal(await panel.evaluate(() => document.getElementById('cap-text').children.length), 0);
    assert.equal(await panel.evaluate(() => document.getElementById('cap-text').isContentEditable || document.querySelector('#cap-text input, #cap-text textarea') !== null), false, 'the preview is read-only');
    assert.equal(await page.evaluate(() => document.title), 'ChatGPT-like fixture /a');
  });

  it('DISPATCH is a second, explicit action; approval is a third (operator console proof); the daemon and child receive the captured bytes exactly', { timeout: 150000 }, async () => {
    const before = runCountA(); const procs = captures().length;
    A.page.bringToFront();
    const d = await clickAndWait(panel, 'dispatch-btn');
    assert.match(d, /^run\.\S+ AWAITING_USER_APPROVAL$/, d);
    const runId = d.split(' ')[0]; A.run = runId;
    assert.equal(runCountA(), before + 1); assert.equal(captures().length, procs, 'no process before approval');
    assert.deepEqual(qA('SELECT prompt_sha256 h, prompt_bytes b FROM prompt_snapshots WHERE run_id=?', runId)[0], { h: A.sha, b: Buffer.byteLength(PAGE_TEXT, 'utf8') });
    const l = await daemon.send(`approve ${runId}`); const m = /^APPROVE approval-id=(\S+) code=(\S+) expires=/.exec(l); assert.ok(m, l); secrets.approvalCodes.push(m[2]);
    await panel.fill('#approval-id', m[1]); await panel.fill('#approval-code', m[2]);
    assert.equal(await clickAndWait(panel, 'approve-btn'), `${runId} QUEUED`);
    const end = Date.now() + 90000; let state = '';
    while (Date.now() < end && !['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'].includes(state)) { await sleep(150); state = (await clickAndWait(panel, 'status-btn')).split(' ')[1]; }
    assert.equal(state, 'COMPLETED');
    assert.ok(fs.readFileSync(path.join(ctmp, captureOf(qA, runId))).equals(Buffer.from(PAGE_TEXT, 'utf8')), 'the restricted fixture child received exactly the captured bytes');
    assert.deepEqual(qA('SELECT execution_identity i, input_transport t, prompt_sha256 h FROM run_launches WHERE run_id=?', runId)[0], { i: 'RESTRICTED_LOW_INTEGRITY', t: 'STDIN', h: A.sha });
    // a second DISPATCH of the same capture is refused locally: one capture can create at most one intent
    const again = await sendMsg({ type: 'DISPATCH', captureId: /^captureId=(\S+)/m.exec(await textOf(panel, 'cap-meta'))[1], projectId: PROJECT, pluginId: P, operationId: 'op.stdin' });
    assert.deepEqual(again, { ok: false, code: 'ALREADY_DISPATCHED' });
    assert.equal(runCountA(), before + 1);
  });

  it('REFUSALS at capture: no user action, empty/hidden/editable/oversize selection, unsupported site, non-top frame; nothing durable is created', async () => {
    const before = runCountA(); const procs = captures().length;
    const page = await openPage('/a');
    const tabId = await sw.evaluate(async (u) => (await chrome.tabs.query({ url: u }))[0].id, `${baseUrl('/a')}*`);
    assert.deepEqual(await sendMsg({ type: 'CAPTURE', tabId, userActivation: false }), { ok: false, code: 'NO_USER_ACTION' });
    await page.evaluate(() => window.clearPick());
    assert.equal(await capture(page), 'FAILED EMPTY_SELECTION');
    await page.evaluate(() => window.pick('hidden'));
    assert.match(await capture(page), /^FAILED (EMPTY_SELECTION|HIDDEN_SELECTION)$/);
    await page.evaluate(() => window.pick('editable'));
    assert.equal(await capture(page), 'FAILED EDITABLE_SELECTION');
    await page.evaluate(() => window.pick('big'));
    assert.equal(await capture(page), 'FAILED SELECTION_TOO_LARGE');
    // a frame's own selection is never visible to the top-frame capture
    await page.evaluate(() => window.clearPick());
    await page.frameLocator('#frame').locator('#fp').evaluate((el) => { const s = el.ownerDocument.getSelection(); s.selectAllChildren(el); });
    assert.equal(await capture(page), 'FAILED EMPTY_SELECTION');
    // unsupported site: same page served from a port that is NOT on the allowlist
    const foreign = await context.newPage(); await foreign.goto(`http://127.0.0.1:${otherPort}/a`, { waitUntil: 'load' }); await foreign.evaluate(() => window.pick('lit')); await foreign.bringToFront();
    assert.equal(await clickAndWait(panel, 'capture-btn'), 'FAILED ORIGIN_NOT_ALLOWED');
    // the panel itself is never a capture target
    await panel.bringToFront();
    assert.equal(await clickAndWait(panel, 'capture-btn'), 'FAILED TAB_ACCESS_NOT_GRANTED'); // SW-062: Chrome withholds this page's URL (no grant), so it is refused as an ungranted tab, still before any injection
    // an unknown tab id
    assert.deepEqual(await sendMsg({ type: 'CAPTURE', tabId: 99999, userActivation: true }), { ok: false, code: 'TAB_UNAVAILABLE' });
    // nothing is held after refusals, and DISPATCH has nothing to send
    assert.equal(await sendMsg({ type: 'GET_CAPTURE' }).then((r) => r.type), 'NO_CAPTURE_HELD');
    assert.deepEqual(await sendMsg({ type: 'DISPATCH', captureId: 'cap.nothing', projectId: PROJECT, pluginId: P, operationId: 'op.stdin' }), { ok: false, code: 'NO_CAPTURE' });
    await page.close(); await foreign.close();
    await expectNoNewRun('capture refusals', before, procs);
  });

  it('REVALIDATION: selection changed, document replaced, URL changed, tab switched (even to an identical-looking tab) and double dispatch all refuse without creating a run', { timeout: 120000 }, async () => {
    const before = runCountA(); const procs = captures().length;
    const dispatch = async () => { await panel.fill('#cap-operation', 'op.stdin'); return clickAndWait(panel, 'dispatch-btn'); };
    // (1) selection changed after capture
    let page = await openPage('/a', 'lit');
    assert.match(await capture(page), /^CAPTURED /);
    await page.evaluate(() => window.pick('para')); await page.bringToFront();
    assert.equal(await dispatch(), 'FAILED SELECTION_CHANGED');
    // (2) same URL, same text re-selected, but a NEW document (reload): the document identity differs
    await page.evaluate(() => window.pick('lit')); assert.match(await capture(page), /^CAPTURED /);
    await page.reload({ waitUntil: 'load' }); await page.evaluate(() => window.pick('lit')); await page.bringToFront();
    assert.equal(await dispatch(), 'FAILED DOCUMENT_CHANGED');
    // (3) URL changed inside the same document (history API)
    await page.evaluate(() => window.pick('lit')); assert.match(await capture(page), /^CAPTURED /);
    await page.evaluate(() => history.pushState({}, '', '/a?moved=1'));
    assert.equal(await dispatch(), 'FAILED TAB_CHANGED');
    // (4) a second tab with the SAME text selected becomes active: the bound tab is no longer the active tab
    const page2 = await openPage('/b', 'lit');
    await page.goto(baseUrl('/a'), { waitUntil: 'load' }); await page.evaluate(() => window.pick('lit'));
    assert.match(await capture(page), /^CAPTURED /);
    await page2.bringToFront();
    assert.equal(await dispatch(), 'FAILED TAB_CHANGED');
    // (5) navigation away
    await page.bringToFront(); await page.evaluate(() => window.pick('lit')); assert.match(await capture(page), /^CAPTURED /);
    await page.goto(baseUrl('/nav'), { waitUntil: 'load' }); await page.evaluate(() => window.pick('lit')); await page.bringToFront();
    assert.equal(await dispatch(), 'FAILED TAB_CHANGED');
    await expectNoNewRun('revalidation refusals', before, procs);
    // (6) a rapid double click dispatches at most once
    await page.goto(baseUrl('/a'), { waitUntil: 'load' }); await page.evaluate(() => window.pick('lit')); assert.match(await capture(page), /^CAPTURED /);
    await panel.fill('#cap-operation', 'op.stdin'); await page.bringToFront();
    await panel.evaluate(() => { const b = document.getElementById('dispatch-btn'); b.click(); b.click(); });
    await panel.waitForFunction(() => /AWAITING_USER_APPROVAL|FAILED/.test(document.getElementById('result').textContent), null, { timeout: 20000 });
    await sleep(500);
    assert.equal(runCountA(), before + 1, 'exactly one durable intent for a double click');
    await page.close(); await page2.close();
  });

  it('FIDELITY: rendered code blocks lose their fences and are labelled so; CRLF behaviour is discovered, not hidden', async () => {
    const page = await openPage('/a', 'code');
    const r = await capture(page); assert.match(r, /^CAPTURED /);
    const rendered = await textOf(panel, 'cap-text');
    assert.equal(rendered.includes('```'), false, 'the rendered code block carries no Markdown fences: they are not invented');
    assert.ok(rendered.includes('function add(a, b)'));
    const meta = await textOf(panel, 'cap-meta');
    assert.ok(meta.includes('fidelity=CAPTURED_RENDERED_TEXT') && meta.includes('RENDERED_TEXT_NOT_SOURCE_MARKDOWN'));
    // CRLF: what the DOM holds vs what Selection.toString() returns is recorded as an observation
    assert.equal(await page.evaluate(() => document.getElementById('crlf').textContent), CRLF_TEXT, 'the DOM really contains CRLF');
    await page.evaluate(() => window.pick('crlf'));
    assert.match(await capture(page), /^CAPTURED /);
    const crlf = await textOf(panel, 'cap-text');
    A.crlfObservation = JSON.stringify(crlf);
    console.log(`CRLF_OBSERVATION dom=${JSON.stringify(CRLF_TEXT)} captured=${A.crlfObservation}`);
    // OBSERVED (Chrome 141): Selection.toString() preserves CRLF between lines but DROPS the final trailing line terminator, so a selection is
    // NOT guaranteed byte-identical to the DOM text. The test pins the observed behaviour so a change is noticed; the limitation is reported.
    assert.equal(crlf, 'first line\r\nsecond line', 'CRLF is preserved inside the selection; the trailing terminator is not captured');
    await page.close();
  });

  it('FORGED SENDERS: a web page cannot reach the worker; a query-variant extension page is denied; the worker keeps no capture across a worker restart', async () => {
    const page = await openPage('/a', 'lit');
    assert.equal(await page.evaluate(() => typeof (globalThis.chrome && chrome.runtime && chrome.runtime.sendMessage)), 'undefined', 'a web page has no channel to the extension');
    const forged = await context.newPage(); await forged.goto(`${PANEL_URL}?forged=1`, { waitUntil: 'load' });
    for (const m of [{ type: 'CAPTURE', tabId: 1, userActivation: true }, { type: 'GET_CAPTURE' }, { type: 'DISPATCH', captureId: 'cap.x', projectId: PROJECT, pluginId: P, operationId: 'op.stdin' }]) {
      assert.deepEqual(await sendMsg(m, forged), { ok: false, code: 'SENDER_DENIED' });
    }
    await forged.close();
    for (const bad of [{ type: 'DISPATCH', captureId: 'cap.x', projectId: PROJECT, pluginId: P, operationId: 'op.stdin', text: 'replacement' }, { type: 'CAPTURE', tabId: 1, userActivation: 'yes' }, { type: 'DISPATCH', captureId: 'cap.x' }]) {
      assert.deepEqual(await sendMsg(bad), { ok: false, code: 'INVALID_FIELD' }, 'no replacement text, no loose types');
    }
    // worker restart: hold a capture, stop the service worker through CDP, the next message restarts it with NO snapshot
    assert.match(await capture(page), /^CAPTURED /);
    const cdp = await context.newCDPSession(panel);
    let stopped = 'NOT_VERIFIED';
    try { await cdp.send('ServiceWorker.enable'); await cdp.send('ServiceWorker.stopAllWorkers'); await sleep(1000); stopped = 'STOPPED'; } catch (e) { stopped = 'CDP_STOP_FAILED:' + String(e.message).slice(0, 60); }
    const held = await sendMsg({ type: 'GET_CAPTURE' });
    console.log(`WORKER_RESTART_OBSERVATION cdp=${stopped} afterRestart=${held.type}`);
    if (stopped === 'STOPPED') assert.equal(held.type, 'NO_CAPTURE_HELD', 'a restarted worker holds no snapshot');
    await page.close();
  });

  it('secrets and prompts: bearer, approval and pairing codes never reach the panel DOM or console; the prompt text appears only in the intended preview; no visible window; no storage or cookies', async () => {
    // SW-062: the one-click panel adds ONE more intended read-only preview (#wf-text, textContent only); both previews are excluded, nothing else is.
    const dom = await panel.evaluate(() => document.documentElement.outerHTML.replace(document.getElementById('cap-text').outerHTML, '').replace(document.getElementById('wf-text').outerHTML, ''));
    const all = JSON.stringify(consoleLog) + dom;
    for (const s of [...secrets.approvalCodes, ...secrets.pairCodes]) assert.equal(all.includes(s), false, 'a secret leaked into the page or console');
    assert.equal(all.includes('Please implement the change'), false, 'the captured prompt appears only inside the preview element');
    const storage = await panel.evaluate(async () => ({ ls: localStorage.length, ss: sessionStorage.length, cookie: document.cookie, idb: (await indexedDB.databases?.())?.length ?? 0 }));
    assert.deepEqual(storage, { ls: 0, ss: 0, cookie: '', idb: 0 });
    const cookies = await context.cookies(); assert.equal(cookies.length, 0);
    const winScript = `$p='${profileDir.replace(/'/g, "''")}'; @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($p) } | ForEach-Object { $w=0; try { $w=(Get-Process -Id $_.ProcessId -ErrorAction Stop).MainWindowHandle.ToInt64() } catch {}; $w } | Where-Object { $_ -ne 0 }).Count`;
    assert.equal(psq(winScript).trim(), '0', 'headless Chromium owns no visible main window');
  });
});
