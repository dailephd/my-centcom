import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { PassThrough } from 'node:stream';
import { execFileSync, spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { startSecureDaemon, SecureStartupError } from '../../apps/daemon/dist/bootstrap/secureMain.js';
import { createOperationCatalog } from '../../apps/daemon/dist/plugins/registry/operationCatalog.js';

/**
 * SW-038 operator -> secure daemon -> real loopback HTTP -> real SQLite, through the REAL startSecureDaemon with a
 * data root under .switchyard-data/sw038/ (hardened private directory). Operator input is an INJECTED stream
 * (TEST_OPERATOR_INPUT): it proves the command path, NOT a human gesture or physical consent. HTTP calls come from
 * Node, which is not a browser, so Origin is set by hand here; the genuine Chromium Origin proof is the separate
 * b02-sidepanel probe. Run: node --test tests/vertical/b02-operator-startup.probe.mjs
 */

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw038');
const TESTDATA = path.join(ROOT, '.switchyard-data', 'sw038');
const MAIN_JS = path.join(ROOT, 'apps', 'daemon', 'dist', 'bootstrap', 'main.js');
const EXT1 = 'a'.repeat(32);
const EXT2 = 'b'.repeat(32);
const O1 = `chrome-extension://${EXT1}`;
const O2 = `chrome-extension://${EXT2}`;
const PLUGIN = 'plugin.b02-neutral';
const clock = { now: Date.now() };
const catalog = () => createOperationCatalog([
  { pluginId: PLUGIN, operationId: 'op.read', effectClass: 'read', verified: true },
  { pluginId: PLUGIN, operationId: 'op.write', effectClass: 'write_project', verified: true },
]);
const inside = (c, p) => path.resolve(c).toLowerCase().startsWith(path.resolve(p).toLowerCase() + path.sep);

let run, repo, dataRoot, dbFile, d, con;
const S = { secrets: [] };
const kids = new Set();
const handles = () => process.getActiveResourcesInfo().filter((n) => n === 'ProcessWrap').length;

function call(base, method, p, { headers = {}, body } = {}) {
  return new Promise((res, rej) => {
    const u = new URL(base);
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const h = { ...headers };
    if (payload !== undefined) { h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(payload); }
    const r = http.request({ host: u.hostname, port: u.port, path: p, method, headers: h }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json; try { json = JSON.parse(text); } catch { /* not json */ }
        res({ status: resp.statusCode, headers: resp.headers, text, json });
      });
    });
    r.on('error', rej);
    if (payload !== undefined) r.write(payload);
    r.end();
  });
}

function rawRows(sql, ...a) {
  const db = new DatabaseSync(dbFile, { readOnly: true });
  try { return db.prepare(sql).all(...a).map((r) => ({ ...r })); } finally { db.close(); }
}
const events = (id) => rawRows('SELECT state s FROM run_events WHERE run_id=? ORDER BY sequence_no', id).map((e) => e.s);
const counts = () => JSON.stringify(['run_intents', 'run_events', 'grants', 'principals', 'approval_challenges', 'pairing_challenges'].map((t) => rawRows(`SELECT COUNT(*) n FROM ${t}`)[0].n));

/** An operator console harness over injected streams. */
function consoleOver(daemon) {
  const t = { text: '' };
  daemon.operator.__out.on('data', (c) => { t.text += c.toString('utf8'); });
  const api = {
    get text() { return t.text; },
    mark: () => t.text.length,
    send: (line) => daemon.operator.__in.write(line + '\n'),
    async waitFor(re, from = 0, ms = 8000) {
      const until = Date.now() + ms;
      for (;;) {
        const m = re.exec(t.text.slice(from));
        if (m) return m;
        if (Date.now() > until) throw new Error('console timeout waiting for ' + re + ' in ' + JSON.stringify(t.text.slice(from).slice(0, 200)));
        await new Promise((r) => setTimeout(r, 15));
      }
    },
    async cmd(line, re) { const m = api.mark(); api.send(line); return api.waitFor(re, m); },
  };
  return api;
}

async function boot(over = {}) {
  const input = new PassThrough();
  const output = new PassThrough();
  const daemon = await startSecureDaemon({
    projectRoot: ROOT,
    dataRoot,
    operationCatalog: catalog(),
    approvedProject: { projectId: 'project.sw038', root: repo },
    operatorConsole: { input, output, allowInjectedTestStreams: true },
    now: () => clock.now,
    ...over,
  });
  daemon.operator.__in = input;
  daemon.operator.__out = output;
  daemon.operator.__run = daemon.operator.run();
  return daemon;
}

before(() => {
  assert.ok(inside(os.tmpdir(), SCRATCH), `TEMP/TMP must be set under ${SCRATCH} (got ${os.tmpdir()})`);
  assert.ok(fs.existsSync(path.join(TESTDATA, '.sw038-owner')) && fs.existsSync(path.join(SCRATCH, '.sw038-owner')), 'task-owned roots must exist');
  const id = crypto.randomBytes(5).toString('hex');
  run = path.join(TESTDATA, 'run-' + id);
  fs.mkdirSync(run);
  fs.writeFileSync(path.join(run, '.sw038-owner'), 'owned by b02-operator-startup.probe.mjs\n', { flag: 'wx' });
  dataRoot = path.join(run, 'ledger');
  dbFile = path.join(dataRoot, 'secure-ledger.db');
  const scratchRun = path.join(SCRATCH, 'run-' + id);
  fs.mkdirSync(scratchRun);
  fs.writeFileSync(path.join(scratchRun, '.sw038-owner'), 'owned\n', { flag: 'wx' });
  repo = path.join(scratchRun, 'repo');
  fs.mkdirSync(repo);
  execFileSync('git', ['init', '--quiet'], { cwd: repo, windowsHide: true, shell: false, stdio: 'ignore' });
});
after(async () => {
  for (const k of kids) k.kill('SIGKILL');
  for (const x of [d]) { try { await x?.close(); } catch { /* closed */ } }
  const scratchRun = repo ? path.dirname(repo) : undefined;
  for (const p of [run, scratchRun]) {
    if (p && fs.existsSync(path.join(p, '.sw038-owner'))) {
      try { fs.rmSync(p, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch (e) { console.log('not removed:', e.code); }
    }
  }
});

describe('SW-038 trusted local operator -> startSecureDaemon -> HTTP -> SQLite (TEST_OPERATOR_INPUT, not a human gesture)', () => {
  it('POSITIVE: pair, grant, prepare, approve, POST status, cancel, restart: exact events, no child process', { timeout: 120000 }, async () => {
    d = await boot();
    con = consoleOver(d);
    await con.waitFor(/OPERATOR_CONSOLE TEST_OPERATOR_INPUT/);
    assert.ok(fs.existsSync(dbFile));
    const acl = execFileSync('icacls', [dataRoot], { windowsHide: true, shell: false, encoding: 'utf8' });
    assert.equal(/CodexSandboxUsers|Administrators|Everyone|\(I\)/.test(acl), false, 'the production data root is private');
    const h0 = handles();

    // operator issues a pairing code; the (simulated) extension origin completes pairing over real HTTP
    const pair = await con.cmd(`pair ${EXT1}`, /PAIR challenge-id=(\S+) code=(\S+) expires=\S+ \(shown once\)/);
    S.secrets.push(pair[2]);
    const m = con.mark();
    const paired = await call(d.url, 'POST', '/v1/pairing/complete', { headers: { origin: O1 }, body: { schemaVersion: 1, challengeId: pair[1], code: pair[2] } });
    assert.equal(paired.status, 200);
    S.p1 = paired.json.principalId; S.t1 = paired.json.bearerToken; S.secrets.push(S.t1);
    const notice = await con.waitFor(/NOTICE paired principal-id=(\S+) extension-id=(\S+)/, m);
    assert.deepEqual([notice[1], notice[2]], [S.p1, EXT1], 'the human learns the principal id through the console, never through a list API');
    assert.equal(con.text.includes(S.t1), false, 'the bearer is never printed');

    await con.cmd(`grant ${S.p1} ${PLUGIN} op.read`, /GRANT OK expires=\S+/);
    S.h1 = { origin: O1, authorization: 'Bearer ' + S.t1 };
    const prep = (n) => ({ schemaVersion: 1, requestId: 'req.' + n, projectId: 'project.sw038', pluginId: PLUGIN, operationId: 'op.read', idempotencyKey: 'idem.' + n, params: { prompt: 'SW038_PROMPT_' + n }, requestedAt: new Date(clock.now).toISOString(), requiresUserApproval: true });
    S.prep = prep;
    const pr = await call(d.url, 'POST', '/v1/runs/prepare', { headers: S.h1, body: prep(1) });
    assert.equal(pr.status, 202);
    S.runA = pr.json.runId;
    assert.deepEqual(events(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL']);

    const ap = await con.cmd(`approve ${S.runA}`, /APPROVE approval-id=(\S+) code=(\S+) expires=\S+ \(shown once\)/);
    S.secrets.push(ap[2]);
    const approved = await call(d.url, 'POST', `/v1/runs/${S.runA}/approve`, { headers: S.h1, body: { schemaVersion: 1, approvalId: ap[1], approvalCode: ap[2] } });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.lifecycleState, 'QUEUED');
    assert.deepEqual(events(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);

    const st = (id = S.runA) => call(d.url, 'POST', `/v1/runs/${id}/status`, { headers: S.h1, body: { schemaVersion: 1 } });
    S.st = st;
    assert.equal((await st()).json.lifecycleState, 'QUEUED');
    const get = await call(d.url, 'GET', `/v1/runs/${S.runA}`, { headers: S.h1 });
    assert.equal(get.text, (await st()).text, 'GET and POST status stay identical');
    assert.equal((await call(d.url, 'GET', `/v1/runs/${S.runA}`, { headers: { authorization: S.h1.authorization } })).status, 403, 'GET still requires Origin');

    const cn = await call(d.url, 'POST', `/v1/runs/${S.runA}/cancel`, { headers: S.h1, body: { schemaVersion: 1, reason: 'sw038 probe' } });
    assert.equal(cn.status, 200);
    assert.equal((await st()).json.lifecycleState, 'CANCELLED');
    assert.deepEqual(events(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
    assert.equal(handles(), h0, 'no process was started by console, HTTP or SQLite activity');
  });

  it('RESTART: quit ends the console cleanly; a new daemon on the same private root keeps the exact state and the same bearer', { timeout: 120000 }, async () => {
    const before = counts();
    con.send('quit');
    assert.equal(await d.operator.__run, 'QUIT');
    await d.close();
    d = await boot();
    con = consoleOver(d);
    await con.waitFor(/TEST_OPERATOR_INPUT/);
    assert.equal(d.recovered, 0);
    assert.equal(counts(), before);
    assert.equal((await S.st()).json.lifecycleState, 'CANCELLED');
    assert.deepEqual(events(S.runA), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'CANCEL_REQUESTED', 'CANCELLED']);
  });

  it('CONSOLE NEGATIVES: unknown principal, unverified or non-read operation, unknown or non-pending run, bad syntax: fixed errors, zero database change', async () => {
    const before = counts();
    await con.cmd(`grant prin.doesnotexist ${PLUGIN} op.read`, /ERR PRINCIPAL_NOT_ACTIVE/);
    await con.cmd(`grant ${S.p1} ${PLUGIN} op.unknown`, /ERR OPERATION_NOT_VERIFIED/);
    await con.cmd(`grant ${S.p1} plugin.other op.read`, /ERR OPERATION_NOT_VERIFIED/);
    await con.cmd(`grant ${S.p1} ${PLUGIN} op.write`, /ERR OPERATION_NOT_VERIFIED/); // verified, but write_project: never grantable here
    await con.cmd('approve run.' + '0'.repeat(32), /ERR RUN_NOT_FOUND/);
    await con.cmd(`approve ${S.runA}`, /ERR APPROVAL_RUN_NOT_PENDING/); // cancelled run
    await con.cmd(`revoke ${S.p1} ${PLUGIN} op.unknown`, /REVOKE OK count=0/);
    for (const bad of ['rm -rf /', `grant ${S.p1}`, 'approve ../../x', 'pair ' + 'z'.repeat(32), '\u001b[2J', 'a'.repeat(300)]) {
      const m = con.mark();
      con.send(bad);
      await con.waitFor(/ERR [A-Z_]+/, m);
    }
    assert.equal(counts(), before, 'no row changed');
    assert.equal(S.secrets.some((s) => s === S.t1 && con.text.includes(s)), false, 'the bearer never reached the console');
  });

  it('AUTHORIZATION: replay, foreign and expired proofs, foreign principal, wrong Origin, revoked grant: denied with zero unintended events', { timeout: 120000 }, async () => {
    const t0 = con.mark();
    await con.cmd(`grant ${S.p1} ${PLUGIN} op.read`, /GRANT OK/);
    const mk = async (n) => (await call(d.url, 'POST', '/v1/runs/prepare', { headers: S.h1, body: S.prep(n) })).json.runId;
    const issue = async (id) => { const r = await con.cmd(`approve ${id}`, /APPROVE approval-id=(\S+) code=(\S+)/); S.secrets.push(r[2]); return { approvalId: r[1], approvalCode: r[2] }; };
    const approve = (id, proof, headers = S.h1) => call(d.url, 'POST', `/v1/runs/${id}/approve`, { headers, body: { schemaVersion: 1, ...proof } });

    // exact replay is a duplicate with no new event; an altered code is denied
    const runB = await mk(2); const pB = await issue(runB);
    assert.equal((await approve(runB, { ...pB, approvalCode: pB.approvalCode.slice(0, -1) + (pB.approvalCode.endsWith('A') ? 'B' : 'A') })).status, 403);
    assert.deepEqual(events(runB), ['CREATED', 'AWAITING_USER_APPROVAL']);
    const first = await approve(runB, pB);
    const again = await approve(runB, pB);
    assert.deepEqual([first.status, first.json.duplicate, again.status, again.json.duplicate], [200, false, 200, true]);
    assert.deepEqual(events(runB), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED']);

    // proof for another run, and an expired proof (injected clock)
    const runC = await mk(3); const runD = await mk(4);
    const pC = await issue(runC);
    assert.equal((await approve(runD, pC)).status, 403);
    const pD = await issue(runD);
    clock.now += 61_000;
    assert.equal((await approve(runD, pD)).status, 403);
    assert.deepEqual(events(runD), ['CREATED', 'AWAITING_USER_APPROVAL']);

    // second principal: cannot see or approve the first principal's run; wrong Origin and missing bearer are refused
    const p2 = await con.cmd(`pair ${EXT2}`, /PAIR challenge-id=(\S+) code=(\S+)/); S.secrets.push(p2[2]);
    const r2 = await call(d.url, 'POST', '/v1/pairing/complete', { headers: { origin: O2 }, body: { schemaVersion: 1, challengeId: p2[1], code: p2[2] } });
    assert.equal(r2.status, 200); S.secrets.push(r2.json.bearerToken);
    const h2 = { origin: O2, authorization: 'Bearer ' + r2.json.bearerToken };
    const foreign = await call(d.url, 'POST', `/v1/runs/${runC}/status`, { headers: h2, body: { schemaVersion: 1 } });
    const unknown = await call(d.url, 'POST', `/v1/runs/run.${'0'.repeat(32)}/status`, { headers: h2, body: { schemaVersion: 1 } });
    assert.equal(foreign.status, 404);
    assert.equal(foreign.text, unknown.text, 'foreign run is indistinguishable from unknown');
    assert.equal((await approve(runC, pC, h2)).status, 404);
    assert.equal((await approve(runC, pC, { origin: O2, authorization: S.h1.authorization })).status, 403, 'a bearer never overrides the origin');
    assert.equal((await approve(runC, pC, { origin: O1 })).status, 401);
    assert.deepEqual(events(runC), ['CREATED', 'AWAITING_USER_APPROVAL']);

    // revoke: prepare and approve are refused, the owner can still cancel
    const runF = await mk(5); const pF = await issue(runF);
    await con.cmd(`revoke ${S.p1} ${PLUGIN} op.read`, /REVOKE OK count=([1-9]\d*)/);
    const runsBefore = rawRows('SELECT COUNT(*) n FROM run_intents')[0].n;
    assert.equal((await call(d.url, 'POST', '/v1/runs/prepare', { headers: S.h1, body: S.prep(6) })).status, 403);
    assert.equal(rawRows('SELECT COUNT(*) n FROM run_intents')[0].n, runsBefore);
    assert.equal((await approve(runF, pF)).status, 403);
    await con.cmd(`approve ${runC}`, /ERR APPROVAL_NOT_AUTHORIZED/);
    assert.deepEqual(events(runF), ['CREATED', 'AWAITING_USER_APPROVAL']);
    assert.equal((await call(d.url, 'POST', `/v1/runs/${runF}/cancel`, { headers: S.h1, body: { schemaVersion: 1, reason: 'revoked' } })).status, 200);
    assert.deepEqual(events(runF), ['CREATED', 'AWAITING_USER_APPROVAL', 'CANCELLED']);
    assert.equal(con.text.slice(t0).includes(S.t1), false, 'the bearer never appears on the console');
  });

  it('STARTUP NEGATIVES: wrong Git root, rebound project id, traversal, invalid console options are refused with fixed codes (these checks precede app.listen)', async () => {
    const notGit = path.join(path.dirname(repo), 'plain');
    fs.mkdirSync(notGit);
    const fails = async (over, code) => assert.rejects(async () => { (await startSecureDaemon({ projectRoot: ROOT, dataRoot: path.join(run, 'neg-' + crypto.randomBytes(3).toString('hex')), operationCatalog: catalog(), ...over })).close(); },
      (e) => e instanceof SecureStartupError && e.code === code && e.message === code, code);
    await fails({ approvedProject: { projectId: 'project.x', root: notGit } }, 'APPROVED_PROJECT_INVALID');
    await fails({ approvedProject: { projectId: 'project.x', root: 'relative' } }, 'APPROVED_PROJECT_INVALID');
    await fails({ approvedProject: { projectId: 'bad id', root: repo } }, 'APPROVED_PROJECT_INVALID');
    await fails({ dataRoot: run + '\\a\\..\\b' }, 'DATA_ROOT_INVALID');
    await fails({ operatorConsole: { input: {}, output: {} } }, 'OPERATOR_CONSOLE_INVALID');
    // the same project id may not be silently rebound to another root
    const other = path.join(path.dirname(repo), 'repo2');
    fs.mkdirSync(other);
    execFileSync('git', ['init', '--quiet'], { cwd: other, windowsHide: true, shell: false, stdio: 'ignore' });
    con.send('quit');
    await d.operator.__run;
    await d.close();
    await assert.rejects(async () => (await boot({ approvedProject: { projectId: 'project.sw038', root: other } })).close(), (e) => e instanceof SecureStartupError && e.code === 'APPROVED_PROJECT_INVALID');
    d = await boot(); // the original binding still works afterwards
    con = consoleOver(d);
    await con.waitFor(/TEST_OPERATOR_INPUT/);
  });

  it('PRODUCTION NON-TTY DENIAL: injected-less streams yield no console; a real child with piped stdio refuses --operator-console before touching data', { timeout: 60000 }, async () => {
    // in-process: no allowInjectedTestStreams and non-TTY streams -> inert
    const input = new PassThrough(); const output = new PassThrough();
    const dd = await startSecureDaemon({ projectRoot: ROOT, dataRoot: path.join(run, 'nontty'), operatorConsole: { input, output } });
    try {
      let seen = ''; output.on('data', (c) => { seen += c; });
      assert.equal(await dd.operator.run(), 'DENIED_NOT_ATTENDED');
      input.write(`pair ${EXT1}\n`);
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(seen, '');
      assert.equal(input.listenerCount('data'), 0);
    } finally { await dd.close(); }

    const childEnv = (extra) => {
      const clean = { ...process.env };
      for (const k of Object.keys(clean)) if (k.startsWith('MY_CENTCOM_') || k === 'PORT') delete clean[k];
      return { ...clean, MY_CENTCOM_PROJECT_ROOT: ROOT, PORT: '0', ...extra };
    };
    const runChild = (args, env) => {
      const child = spawn(process.execPath, [MAIN_JS, ...args], { shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], cwd: ROOT, env });
      kids.add(child);
      const st = { out: '', err: '', exit: undefined, bytes: 0 };
      const cap = (c, k) => { st.bytes += c.length; if (st.bytes > 256 * 1024) child.kill('SIGKILL'); else st[k] += c.toString('utf8'); };
      child.stdout.on('data', (c) => cap(c, 'out')); child.stderr.on('data', (c) => cap(c, 'err'));
      st.done = new Promise((res) => child.once('exit', (code) => { st.exit = code; kids.delete(child); res(code); }));
      const timer = setTimeout(() => child.kill('SIGKILL'), 20_000);
      st.done.then(() => clearTimeout(timer));
      st.stop = async () => { if (st.exit === undefined) { child.kill(); await st.done; } };
      return st;
    };
    const refusedRoot = path.join(run, 'never-created');
    const bad = runChild(['--operator-console'], childEnv({ MY_CENTCOM_DATA_ROOT: refusedRoot }));
    assert.notEqual(await bad.done, 0);
    assert.match(bad.err, /Startup failure: OPERATOR_TTY_REQUIRED/);
    assert.doesNotMatch(bad.out, /listening/);
    assert.equal(fs.existsSync(refusedRoot), false, 'the data root was not even created');
    assert.doesNotMatch(bad.err + bad.out, /[A-Za-z]:\\|PAIR|code=/);

    // the ordinary production start (no console) uses a hardened private root and listens on loopback
    const okRoot = path.join(run, 'child-private');
    const ok = runChild([], childEnv({ MY_CENTCOM_DATA_ROOT: okRoot }));
    try {
      const until = Date.now() + 20_000;
      let port;
      while (!port && Date.now() < until) {
        const m = /listening at http:\/\/127\.0\.0\.1:(\d+)/.exec(ok.out);
        if (m) port = Number(m[1]);
        else if (ok.exit !== undefined) throw new Error('child exited: ' + ok.err);
        else await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(port, 'child listened');
      assert.deepEqual((await call('http://127.0.0.1:' + port, 'GET', '/health')).json, { status: 'ok' });
      const acl = execFileSync('icacls', [okRoot], { windowsHide: true, shell: false, encoding: 'utf8' });
      assert.equal(/CodexSandboxUsers|Administrators|Everyone|\(I\)/.test(acl), false);
    } finally { await ok.stop(); }
    // the default production data root (an unprepared shared .switchyard-data) is never silently used with weak permissions
    const shared = runChild([], childEnv({ MY_CENTCOM_DATA_ROOT: path.join(ROOT, '.switchyard-data') }));
    assert.notEqual(await shared.done, 0);
    assert.match(shared.err, /PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED/);
  });

  it('SECRETS AND PROCESSES: no code or bearer on disk, no process-launching module in the request path', async () => {
    con.send('quit');
    await d.operator.__run;
    await d.close();
    assert.ok(S.secrets.length >= 6);
    // SW-062: the scan now descends into logs/ (the rotated diagnostic log lives inside the private data root), so the REAL daemon's log is checked for secrets too.
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
    const files = walk(dataRoot);
    assert.ok(files.some((f) => f.endsWith(path.join('logs', 'daemon.log'))), 'the daemon wrote its diagnostic log under <private data root>/logs');
    for (const f of files) {
      const bytes = fs.readFileSync(f);
      for (const s of S.secrets) assert.equal(bytes.includes(Buffer.from(s)), false, `secret found in ${path.basename(f)}`);
    }
    const dist = (p) => fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'dist', ...p.split('/')), 'utf8');
    for (const f of ['transports/http/secureRoutes.js', 'runs/durableIntentCoordinator.js', 'projects/pairedAuthority.js', 'storage/sqliteLedger.js', 'bootstrap/secureMain.js', 'bootstrap/operatorConsole.js', 'plugins/registry/operationCatalog.js']) {
      assert.doesNotMatch(dist(f), /child_process/, f);
    }
    assert.match(dist('bootstrap/privateDataRoot.js'), /child_process/); // the one startup-only ACL helper
    assert.equal(kids.size, 0, 'no owned child survives');
  });
});
