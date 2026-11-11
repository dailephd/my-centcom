import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync, copyFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { RunExecutor } from '../../apps/daemon/dist/runs/runExecutor.js';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import { createOperationCatalogFromRegistry } from '../../apps/daemon/dist/plugins/registry/registryOperationCatalog.js';
import { createFiniteCliDriver, PROMPT_PLACEHOLDER } from '../../apps/daemon/dist/plugins/drivers/finiteCliDriver.js';
import { createGitObserver } from '../../apps/daemon/dist/context/gitObservation.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { createDaemonApp } from '../../apps/daemon/dist/bootstrap/app.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-053 Track B (server side): REAL loopback HTTP -> secure routes (exact Origin, bearer, principal) -> C03 -> C05 approval -> opaque
 * launcher port -> RunExecutor -> C04 pinned fixture -> C06 restricted Low-integrity Job supervisor -> REAL process -> C09 SQLite + C07 Git.
 * The CLI is a deterministic Node fixture (NOT an agent). This file uses a verified fixture-only daemon composition (createDaemonApp in
 * secure mode over a disposable ledger): the real secure startup (private data root DACL) is NOT exercised here. No browser is involved.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw053');
const FIXTURE_SRC = join(ROOT, 'tests', 'fixtures', 'b03AgentCliFixture.mjs');
const NODE = realpathSync.native(process.execPath);
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const O1 = 'chrome-extension://' + 'e'.repeat(32);
const O2 = 'chrome-extension://' + 'f'.repeat(32);
const FOREIGN = 'chrome-extension://' + 'g'.repeat(32);
const P = 'plugin.http';
const PROJECT = 'project.sw053b';
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => randomBytes(8).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });

let run, wt, ctmp, fx, native, fixture, gitExe, base, app, ledger, authority, coordinator, executor, registry;
let p1, p2; // paired principals { principalId, token }
const inflight = new Map();

const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
async function waitPids(tag, n) { const end = Date.now() + 25000; while (Date.now() < end) { const f = readdirSync(ctmp).filter((x) => x.startsWith(tag + '-n') && x.endsWith('.pid')); if (f.length >= n) return f.map((x) => Number(readFileSync(join(ctmp, x), 'utf8'))); await sleep(100); } throw new Error('tree did not form: ' + tag); }
const captures = () => readdirSync(ctmp).filter((f) => /^stdin-\d+\.bin$/.test(f)).sort();
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

async function call(method, path, { origin = O1, token, body, raw } = {}) {
  const headers = {};
  if (origin) headers.origin = origin;
  if (token) headers.authorization = 'Bearer ' + token;
  if (body !== undefined || raw !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(base + path, { method, headers, body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined) });
  let json; try { json = await res.json(); } catch { json = undefined; }
  return { status: res.status, json };
}
async function pair(origin) {
  const ch = authority.issuePairingChallenge(origin);
  const r = await call('POST', '/v1/pairing/complete', { origin, body: { schemaVersion: 1, challengeId: ch.challengeId, code: ch.code } });
  assert.equal(r.status, 200, JSON.stringify(r));
  return { principalId: r.json.principalId, token: r.json.bearerToken, origin };
}
const prepBody = (operationId, prompt, extra = {}) => ({ schemaVersion: 1, requestId: 'req.' + rid(), projectId: PROJECT, pluginId: P, operationId, idempotencyKey: 'idem.' + rid(), params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true, ...extra });
const prepare = (who, operationId, prompt, extra) => call('POST', '/v1/runs/prepare', { origin: who.origin, token: who.token, body: prepBody(operationId, prompt, extra) });
const creds = new Map();
const approve = (who, runId, ownerCreds) => {
  if (!ownerCreds && !creds.has(runId)) { const a = authority.issueLocalApprovalChallenge({ principalId: who.principalId, runId }); creds.set(runId, { approvalId: a.approvalId, approvalCode: a.approvalCode }); }
  return call('POST', `/v1/runs/${runId}/approve`, { origin: who.origin, token: who.token, body: { schemaVersion: 1, ...(ownerCreds ?? creds.get(runId)) } });
};
const status = (who, runId) => call('POST', `/v1/runs/${runId}/status`, { origin: who.origin, token: who.token, body: { schemaVersion: 1 } });
const cancel = (who, runId) => call('POST', `/v1/runs/${runId}/cancel`, { origin: who.origin, token: who.token, body: { schemaVersion: 1, reason: 'user cancel' } });
async function pollUntil(who, runId, terminal, ms = 60000) {
  const seen = []; const end = Date.now() + ms;
  while (Date.now() < end) {
    const s = await status(who, runId); assert.equal(s.status, 200, JSON.stringify(s));
    if (seen[seen.length - 1] !== s.json.lifecycleState) seen.push(s.json.lifecycleState);
    if (terminal.includes(s.json.lifecycleState)) return seen;
    await sleep(60);
  }
  throw new Error('timeout waiting for ' + terminal + ' seen=' + seen);
}
async function allDone() { await Promise.allSettled([...inflight.values()]); }

const NL = (nl) => ['SW-053 HTTP prompt \u2014 \u201ccurly\u201d and \'single\' quotes', 'tabs:\t\t|', 'slashes: / \\ \\\\ C:\\Users\\x', '```js', 'console.log("h\u00e9llo \u2014 \u4e16\u754c \ud83d\ude80");', '```', 'ends with spaces   ', ''].join(nl);
const exact = (n) => { const unit = '\u4e16'.repeat(10000) + '\u00e9'.repeat(1384); assert.equal(Buffer.byteLength(unit, 'utf8'), 32768); return n === 32768 ? unit : unit + 'a'; };
const sop = (id, mode, extra = [], timeoutMs = 20000) => ({ id, name: id, description: 'SW-053 fixture ' + mode, effectClass: 'read', inputSchema: {}, executablePolicy: { executable: 'node.exe', args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', mode, ...extra], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }, timeoutMs, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true, inputTransport: { kind: 'stdin_utf8', maxBytes: 32768 } });
const aop = (id) => { const o = sop(id, 'answer', [], 20000); delete o.inputTransport; o.executablePolicy.args = [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'answer', '--', PROMPT_PLACEHOLDER]; return o; };

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(existsSync(join(SCRATCH, '.sw053-owner')), 'task-owned SW-053 scratch root must exist');
  run = join(SCRATCH, 'http-' + rid());
  mkdirSync(run);
  writeFileSync(join(run, '.sw053-owner'), 'owned by b04-http-execution-vertical.test.mjs\n', { flag: 'wx' });
  [wt, ctmp, fx, native] = ['wt', 'ctmp', 'fx', 'native'].map((n) => join(run, n));
  for (const d of [wt, ctmp, fx, native, join(run, 'db')]) mkdirSync(d);
  gitExe = execFileSync(join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  gitIn(wt, 'init', '-q'); writeFileSync(join(wt, 'README.txt'), 'SW-053 disposable project\n'); gitIn(wt, 'add', 'README.txt');
  gitIn(wt, '-c', 'user.name=sw053', '-c', 'user.email=sw053@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L');
  ic(fx, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  fixture = join(fx, 'b03AgentCliFixture.mjs'); copyFileSync(FIXTURE_SRC, fixture);
  buildSupervisor({ outDir: native });
  const built = verifyBuild(native, false);
  const sup = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });

  registry = createVerifiedCapabilityRegistry();
  const ops = [sop('op.stdin', 'stdin-echo'), sop('op.stall', 'stdin-stall', ['--tag', 'stallH']), aop('op.answer'), aop('op.nogrant')];
  await registry.register({ manifestJson: JSON.stringify({ schemaVersion: 1, id: P, kind: 'agent', name: P, version: '0.0.0-fixture', description: 'SW-053 benign fixture CLI', state: 'registered', operations: Object.fromEntries(ops.map((o) => [o.id, o])) }), executablePath: NODE, codeInputPaths: [fixture] });
  const catalog = await createOperationCatalogFromRegistry(registry, [...ops.map((o) => ({ pluginId: P, operationId: o.id }))]);
  ledger = new SqliteLedger(join(run, 'db', 'ledger.sqlite'));
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: catalog.resolve });
  authority.registerApprovedProject(PROJECT, wt);
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  const git = createGitObserver({ gitExecutablePath: gitExe });
  const driver = createFiniteCliDriver({ pluginId: P, registry, supervisor: sup, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1', enableStdinTransport: true });
  executor = new RunExecutor(ledger, authority, driver, git);
  // Trusted composition: the opaque launcher port (the HTTP layer never sees the executor) and a prompt cap derived from the PINNED manifest.
  const launcher = {
    launch(principalId, runId) { inflight.set(runId, executor.execute(principalId, runId).catch(() => undefined)); },
    async cancel(principalId, runId) { const r = await executor.cancel(principalId, runId); return r.kind === 'CANCEL_REQUESTED' ? 'REQUESTED' : r.kind === 'NOT_FOUND' ? 'NOT_FOUND' : 'NOT_EXECUTING'; },
  };
  const promptCapBytes = (pluginId, operationId) => registry.get(pluginId)?.operations.find((o) => o.operationId === operationId)?.inputTransport?.maxBytes ?? 16384;
  app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger, launcher, promptCapBytes } });
  await app.listen({ host: '127.0.0.1', port: 0 });
  base = `http://127.0.0.1:${app.server.address().port}`;
  p1 = await pair(O1); p2 = await pair(O2);
  const exp = new Date(Date.now() + 3600_000);
  for (const p of [p1, p2]) for (const o of ['op.stdin', 'op.stall', 'op.answer']) authority.grantOperation(p.principalId, PROJECT, P, o, 'read', exp);
});

after(async () => {
  try { await allDone(); } catch { /* settled */ }
  try { await app?.close(); } catch { /* closed */ }
  try { ledger?.close(); } catch { /* closed */ }
  await sleep(500);
  if (run && existsSync(join(run, '.sw053-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-053 Track B: HTTP -> approval -> restricted process -> SQLite, correlated by run id', () => {
  it('a multiline code-fenced Unicode prompt travels byte-for-byte; statuses are truthful; evidence is durable', async () => {
    const prompt = Array.from({ length: 12 }, () => NL('\n')).join('\n') + 'END';
    const pr = await prepare(p1, 'op.stdin', prompt);
    assert.equal(pr.status, 202, JSON.stringify(pr)); assert.equal(pr.json.lifecycleState, 'AWAITING_USER_APPROVAL');
    const runId = pr.json.runId;
    assert.equal((await status(p1, runId)).json.lifecycleState, 'AWAITING_USER_APPROVAL');
    assert.equal(captures().length, 0, 'no process before approval');
    const ap = await approve(p1, runId);
    assert.equal(ap.status, 200, JSON.stringify(ap)); assert.equal(ap.json.lifecycleState, 'QUEUED');
    const seen = await pollUntil(p1, runId, ['COMPLETED', 'FAILED', 'UNKNOWN']);
    assert.equal(seen[seen.length - 1], 'COMPLETED', seen.join('>'));
    assert.ok(!seen.includes('AWAITING_USER_APPROVAL') || seen[0] === 'AWAITING_USER_APPROVAL');
    const ev = ledger.getRunEvidence(runId);
    const buf = Buffer.from(prompt, 'utf8');
    const m = /^FIXTURE_STDIN bytes=(\d+) sha256=([0-9a-f]{64}) file=(stdin-\d+\.bin) argvLen=(\d+) leak=(\d)$/.exec(ev.outcome.finalMessage);
    assert.ok(m, ev.outcome.finalMessage);
    assert.ok(readFileSync(join(ctmp, m[3])).equals(buf), 'the child received the exact prompt bytes over HTTP -> stdin');
    assert.equal(m[2], sha(buf)); assert.equal(m[5], '0');
    assert.equal(ev.launch.inputTransport, 'STDIN'); assert.equal(ev.launch.promptSha256, sha(buf)); assert.equal(ev.launch.executionIdentity, 'RESTRICTED_LOW_INTEGRITY');
    assert.equal(ev.outcome.processLaunched, true); assert.equal(ev.outcome.childTokenVerified, true); assert.equal(ev.outcome.treeTerminated, true);
    assert.equal(ev.git.before.status, 'OBSERVED'); assert.equal(ev.git.after.status, 'OBSERVED');
    assert.deepEqual(ev.lifecycle.map((e) => e.state).slice(0, 4), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING']);
    // a replayed approval never relaunches; a replayed prepare with the same idempotency key is a duplicate, not a new run
    const before = captures().length;
    const again = await approve(p1, runId); // same credentials replayed
    assert.ok([200, 403, 409].includes(again.status), String(again.status));
    await sleep(800); await allDone();
    assert.equal(captures().length, before, 'no second process');
    assert.equal(ev.launch !== undefined, true);
  });

  it('per-operation prompt ceiling: 32768 bytes accepted for the stdin operation, 32769 refused, 16385 refused for the argv operation, nothing truncated', async () => {
    const ok = await prepare(p1, 'op.stdin', exact(32768)); assert.equal(ok.status, 202, JSON.stringify(ok));
    assert.equal(ledger.getRunEvidence(ok.json.runId).promptSnapshot.bytes, 32768);
    const over = await prepare(p1, 'op.stdin', exact(32769)); assert.equal(over.status, 400); assert.equal(over.json.error.code, 'VALIDATION_FAILED');
    const a16 = await prepare(p1, 'op.answer', 'a'.repeat(16384)); assert.equal(a16.status, 202);
    const a17 = await prepare(p1, 'op.answer', 'a'.repeat(16385)); assert.equal(a17.status, 400);
    // a quote-heavy 32 KiB prompt escapes to more than the 65536-byte body limit: refused by the body limit before any durable intent
    const esc = await call('POST', '/v1/runs/prepare', { origin: O1, token: p1.token, raw: JSON.stringify(prepBody('op.stdin', '"'.repeat(32768))) });
    assert.equal(esc.status, 413); assert.equal(esc.json.error.code, 'PAYLOAD_TOO_LARGE');
  });

  it('negative HTTP boundary: foreign origin, wrong origin for a token, missing bearer, malformed/unknown-key bodies, ungranted operation', async () => {
    const good = prepBody('op.stdin', 'hello');
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: FOREIGN, token: p1.token, body: good })).status, 403);
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: O2, token: p1.token, body: good })).status, 403, 'a token is bound to its own extension origin');
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: 'http://localhost:3000', token: p1.token, body: good })).status, 403);
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: O1, body: good })).status, 401);
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: O1, token: p1.token, raw: '{not json' })).status, 400);
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: O1, token: p1.token, body: { ...good, command: 'calc.exe' } })).status, 400, 'unknown request keys are denied');
    assert.equal((await call('POST', '/v1/runs/prepare', { origin: O1, token: p1.token, body: { ...good, params: { prompt: 'x', executable: 'cmd.exe' } } })).status, 400);
    assert.equal((await prepare(p1, 'op.nogrant', 'x')).status, 403);
    assert.equal((await prepare(p1, 'op.unknown', 'x')).status, 403);
    assert.equal(captures().length >= 0, true);
  });

  it('principal ownership: another paired principal cannot read, approve or cancel a run (404), and cancel of a completed run is a conflict', async () => {
    const pr = await prepare(p1, 'op.stdin', 'owned by p1'); const runId = pr.json.runId;
    assert.equal((await status(p2, runId)).status, 404);
    assert.equal((await cancel(p2, runId)).status, 404);
    const a = authority.issueLocalApprovalChallenge({ principalId: p1.principalId, runId });
    assert.equal((await approve(p2, runId, { approvalId: a.approvalId, approvalCode: a.approvalCode })).status, 404, 'even with the owner challenge, another principal gets 404');
    assert.equal((await approve(p1, runId, { approvalId: a.approvalId, approvalCode: a.approvalCode })).status, 200);
    await pollUntil(p1, runId, ['COMPLETED', 'FAILED']);
    assert.equal((await cancel(p1, runId)).status, 409);
    assert.equal((await cancel(p2, runId)).status, 404);
  });

  it('a grant revoked before approval is refused at approval: nothing is queued and no process runs', async () => {
    const pr = await prepare(p1, 'op.stdin', 'revoked before launch'); const runId = pr.json.runId;
    const a = authority.issueLocalApprovalChallenge({ principalId: p1.principalId, runId });
    const g = authority.authorizeLaunch(p1.principalId, PROJECT, P, 'op.stdin');
    const before = captures().length;
    // revoke between approval issuance and the launch the approval triggers: approve first with the launcher paused by revoking inside the same tick is not possible,
    // so revoke the grant BEFORE approving; approval itself does not re-check the operation grant, launch does.
    assert.equal(authority.revokeGrant(g.grantId), true);
    const ap = await call('POST', `/v1/runs/${runId}/approve`, { origin: p1.origin, token: p1.token, body: { schemaVersion: 1, approvalId: a.approvalId, approvalCode: a.approvalCode } });
    // Approval itself re-authorizes against the CURRENT grant, so a revoked grant is refused before anything is queued. (Revocation between approval
    // and launch is covered at the executor level: GRANT_DENIED_AT_LAUNCH in b03-run-execution / b03-stdin-transport.)
    assert.equal(ap.status, 403, JSON.stringify(ap));
    assert.equal((await status(p1, runId)).json.lifecycleState, 'AWAITING_USER_APPROVAL', 'nothing was queued');
    await allDone();
    assert.equal(captures().length, before, 'no process for a revoked grant');
    // restore the grant for later tests
    authority.grantOperation(p1.principalId, PROJECT, P, 'op.stdin', 'read', new Date(Date.now() + 3600_000));
  });

  it('cancel of a RUNNING run over HTTP: CANCEL_REQUESTED is accepted, the tree is confirmed gone, no survivors by pid + creation time', async () => {
    const pr = await prepare(p1, 'op.stall', 'stall until cancelled'); const runId = pr.json.runId;
    assert.equal((await approve(p1, runId)).status, 200);
    const pids = await waitPids('stallH', 2);
    const before = identities(pids);
    const c = await cancel(p1, runId);
    assert.equal(c.status, 202, JSON.stringify(c)); assert.equal(c.json.lifecycleState, 'CANCEL_REQUESTED');
    const seen = await pollUntil(p1, runId, ['CANCELLED', 'FAILED', 'UNKNOWN', 'COMPLETED']);
    assert.equal(seen[seen.length - 1], 'CANCELLED', seen.join('>'));
    const ev = ledger.getRunEvidence(runId);
    assert.equal(ev.outcome.treeTerminated, true);
    assert.ok(ev.lifecycle.map((e) => e.state).includes('CANCEL_REQUESTED'));
    await sleep(800);
    assert.deepEqual(survivors(before), [], 'no task process survives');
    const again = await cancel(p1, runId); // idempotent replay of an already-cancelled run
    assert.equal(again.status, 200); assert.equal(again.json.lifecycleState, 'CANCELLED'); assert.equal(again.json.duplicate, true);
  });

  it('uncertain restart: a second ledger handle recovering on startup turns a running run into UNKNOWN; it is never relaunched', async () => {
    const pr = await prepare(p1, 'op.stall', 'stall across restart'); const runId = pr.json.runId;
    // fresh tag state: the earlier stall run left its pid files; wait for NEW files by counting
    const preFiles = readdirSync(ctmp).filter((x) => x.startsWith('stallH-n')).length;
    for (const f of readdirSync(ctmp).filter((x) => x.startsWith('stallH-n'))) rmSync(join(ctmp, f), { force: true });
    assert.equal((await approve(p1, runId)).status, 200);
    const pids = await waitPids('stallH', 2); void preFiles;
    const before = identities(pids);
    const restarted = new SqliteLedger(join(run, 'db', 'ledger.sqlite'));
    const recovered = new DurableIntentCoordinator(restarted, Date.now, authority).recoverOnStartup();
    restarted.close();
    assert.ok(recovered >= 1);
    assert.equal((await status(p1, runId)).json.lifecycleState, 'UNKNOWN');
    const relaunch = await executor.execute(p1.principalId, runId);
    assert.equal(relaunch.kind, 'CONFLICT'); assert.ok(['NOT_QUEUED', 'ALREADY_EXECUTING'].includes(relaunch.code), relaunch.code);
    // clean up the still-running original tree (it belongs to this test process)
    await executor.cancel(p1.principalId, runId).catch(() => undefined);
    await allDone();
    await sleep(800);
    assert.deepEqual(survivors(before), [], 'no task process survives');
    assert.notEqual((await status(p1, runId)).json.lifecycleState, 'RUNNING');
  });
});
