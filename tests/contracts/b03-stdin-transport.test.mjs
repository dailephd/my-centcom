import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync, copyFileSync, renameSync, statSync, utimesSync, symlinkSync, openSync, readSync, writeSync, closeSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger, SCHEMA_V1_SQL, MIGRATION_V2_SQL, MIGRATION_V3_SQL, LEDGER_SCHEMA_VERSION } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { RunExecutor } from '../../apps/daemon/dist/runs/runExecutor.js';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import { createOperationCatalogFromRegistry } from '../../apps/daemon/dist/plugins/registry/registryOperationCatalog.js';
import { createFiniteCliDriver, parseCodexExecJsonl, PROMPT_PLACEHOLDER } from '../../apps/daemon/dist/plugins/drivers/finiteCliDriver.js';
import { createGitObserver } from '../../apps/daemon/dist/context/gitObservation.js';
import { createBoundedProcessHost, ProcessHostError } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { createWindowsJobSupervisor, HelperProtocolDecoder, encodeFrame, encodeLaunchRequest } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-052 integration contract: bounded stdin prompt transport, script identity, 120 s trusted timeout and synthetic-workspace behaviour,
 * exercised with REAL Windows processes, the restricted Low-integrity Job supervisor, real SQLite and real git.exe. The CLI is a
 * deterministic fixture (NOT an agent or a model). ACLs and integrity labels are applied only to fresh directories under
 * .switchyard-dev/cache/sw052. The ledger and the synthetic receiver capture synthetic prompts ONLY under that scratch root.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw052');
const FIXTURE_SRC = join(ROOT, 'tests', 'fixtures', 'b03AgentCliFixture.mjs');
const NODE = realpathSync.native(process.execPath);
const NODE_SHA = createHash('sha256').update(readFileSync(NODE)).digest('hex');
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const ORIGIN = 'chrome-extension://' + 'c'.repeat(32);
const P = 'plugin.stdin';
const PROJECT = 'project.sw052';
const PROJECT_W = 'project.sw052w';
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => randomBytes(8).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');

let run, wt, wtw, wt2, ctmp, fx, bin, native, dbFile, fixture, gitExe, unlisted, priv, lowout, junctionDir, built;
let ledger, authority, coordinator, registry, supR, supC, principalId, git, mkDriver, rawDb;
const drivers = {}; const executors = {};
const extraLedgers = [];

const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
const pidFiles = (tag) => readdirSync(ctmp).filter((f) => f.startsWith(tag + '-n') && f.endsWith('.pid'));
async function waitPids(tag, n) { const end = Date.now() + 20000; while (Date.now() < end) { try { const f = pidFiles(tag); if (f.length >= n) return f.map((x) => Number(readFileSync(join(ctmp, x), 'utf8'))); } catch { /* not yet */ } await sleep(100); } throw new Error('tree did not form: ' + tag); }
const captures = () => readdirSync(ctmp).filter((f) => /^stdin-\d+\.bin$/.test(f)).sort();
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const states = (runId) => ledger.getRunEvidence(runId).lifecycle.map((e) => e.state);

const NL = (nl) => ['SW-052 prompt \u2014 \u201ccurly\u201d and \'single\' quotes', 'tabs:\t\t|', 'slashes: / \\ \\\\ C:\\Users\\x', 'json: {"type":"cancel","frame":"MC\u0001C"}', '```js', 'console.log("h\u00e9llo \u2014 \u4e16\u754c \ud83d\ude80");', '```', 'ends with spaces   ', ''].join(nl);
const bigPrompt = (nl) => Array.from({ length: 24 }, () => NL(nl)).join(nl) + 'END';
const exact = (n) => { const unit = '\u4e16'.repeat(10000) + '\u00e9'.repeat(1384); assert.equal(Buffer.byteLength(unit, 'utf8'), 32768); return n === 32768 ? unit : unit + 'a'; };

const sop = (id, mode, extra = [], { maxBytes = 32768, timeoutMs = 20000, noTransport = false, args } = {}) => ({
  id, name: id, description: 'SW-052 fixture ' + mode, effectClass: 'read', inputSchema: {},
  executablePolicy: { executable: 'node.exe', args: args ?? [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', mode, ...extra], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
  timeoutMs, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true,
  ...(noTransport ? {} : { inputTransport: { kind: 'stdin_utf8', maxBytes } }),
});
const aop = (id, mode) => sop(id, mode, [], { noTransport: true, args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', mode, '--', PROMPT_PLACEHOLDER] });
const manifest = (id, ops) => JSON.stringify({ schemaVersion: 1, id, kind: 'agent', name: id, version: '0.0.0-fixture', description: 'SW-052 benign fixture CLI', state: 'registered', operations: Object.fromEntries(ops.map((o) => [o.id, o])) });

async function queue(pluginId, operationId, prompt, projectId = PROJECT) {
  const k = rid();
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, projectId, pluginId, operationId, idempotencyKey: 'idem.' + k, params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode).lifecycleState, 'QUEUED');
  return runId;
}
const exec = (pluginId, runId) => executors[pluginId].execute(principalId, runId);

function expectDelivered(runId, prompt) {
  const buf = Buffer.from(prompt, 'utf8');
  const ev = ledger.getRunEvidence(runId);
  assert.equal(ev.outcome.stdinStatus, 'DELIVERED_EOF'); assert.equal(ev.outcome.stdinBytesWritten, buf.length);
  const m = /^FIXTURE_STDIN bytes=(\d+) sha256=([0-9a-f]{64}) file=(stdin-\d+\.bin) argvLen=(\d+) leak=(\d)$/.exec(ev.outcome.finalMessage);
  assert.ok(m, ev.outcome.finalMessage);
  const received = readFileSync(join(ctmp, m[3]));
  assert.ok(received.equals(buf), 'the synthetic receiver got the exact bytes');
  assert.equal(Number(m[1]), buf.length); assert.equal(m[2], sha(buf)); assert.equal(m[5], '0', 'the prompt was not in argv or the environment');
  assert.equal(ev.launch.inputTransport, 'STDIN'); assert.equal(ev.launch.promptSha256, sha(buf)); assert.equal(ev.launch.promptBytes, buf.length);
  assert.deepEqual(ev.promptSnapshot, { sha256: sha(buf), bytes: buf.length });
  assert.equal(ev.outcome.processLaunched, true); assert.equal(ev.outcome.childTokenVerified, true); assert.equal(ev.outcome.treeTerminated, true);
  return { ev, m };
}

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(existsSync(join(SCRATCH, '.sw052-owner')), 'task-owned SW-052 scratch root must exist');
  run = join(SCRATCH, 'st-' + rid());
  mkdirSync(run);
  writeFileSync(join(run, '.sw052-owner'), 'owned by b03-stdin-transport.test.mjs\n', { flag: 'wx' });
  [wt, wtw, wt2, ctmp, fx, bin, native, unlisted, priv, lowout] = ['wt', 'wtw', 'wt2', 'ctmp', 'fx', 'bin', 'native', 'unlisted', 'private', 'lowout'].map((n) => join(run, n));
  for (const d of [wt, wtw, wt2, ctmp, fx, bin, native, unlisted, priv, lowout, join(run, 'db')]) mkdirSync(d);
  dbFile = join(run, 'db', 'ledger.sqlite');
  gitExe = execFileSync(join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  for (const d of [wt, wtw, wt2]) {
    gitIn(d, 'init', '-q'); writeFileSync(join(d, 'README.txt'), 'SW-052 disposable worktree\n'); gitIn(d, 'add', 'README.txt');
    gitIn(d, '-c', 'user.name=sw052', '-c', 'user.email=sw052@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  }
  const me = execFileSync(join(SYSTEM_ROOT, 'System32', 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], { windowsHide: true, encoding: 'utf8' }).split(',')[1].replace(/[^S0-9-]/g, '');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)');                                                    // approved project: READ-ONLY for the restricted identity
  ic(wtw, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(wtw, '/setintegritylevel', '(OI)(CI)L');         // disposable WRITE copy: task-owned, Low-labelled
  ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L');
  for (const d of [fx, bin]) ic(d, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  // wt2 (a second approved-style project) and unlisted get NO restricted grant; private is user+SYSTEM only; lowout is the deliberate Low-integrity permissive hole
  ic(priv, '/inheritance:r'); ic(priv, '/grant:r', `*${me}:(OI)(CI)(F)`, '*S-1-5-18:(OI)(CI)(F)');
  writeFileSync(join(priv, 'canary.txt'), 'SYNTHETIC-CANARY-NOT-A-SECRET'); writeFileSync(join(unlisted, 'other.txt'), 'unlisted');
  ic(lowout, '/grant', '*S-1-5-32-545:(OI)(CI)(M)'); ic(lowout, '/setintegritylevel', '(OI)(CI)L');
  fixture = join(fx, 'b03AgentCliFixture.mjs'); copyFileSync(FIXTURE_SRC, fixture);
  buildSupervisor({ outDir: native });
  built = verifyBuild(native, false);
  supR = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  supC = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256 });

  registry = createVerifiedCapabilityRegistry();
  const mainOps = [
    sop('op.stdin', 'stdin-echo'), sop('op.small', 'stdin-echo', [], { maxBytes: 64 }), sop('op.early', 'stdin-early'), sop('op.half', 'stdin-half'),
    sop('op.stall', 'stdin-stall', ['--tag', 'stallA'], { timeoutMs: 3500 }), sop('op.stallcancel', 'stdin-stall', ['--tag', 'stallB'], { timeoutMs: 20000 }),
    sop('op.delay', 'stdin-echo', ['--delay', '32000'], { timeoutMs: 60000 }), sop('op.over', 'stdin-echo', [], { timeoutMs: 120001 }),
    sop('op.placeholder', 'stdin-echo', [], { args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'stdin-echo', '--', PROMPT_PLACEHOLDER] }),
    aop('op.answer', 'answer'), aop('op.trywrite', 'trywrite'),
    sop('op.fsprobe', 'answer', [], { noTransport: true, args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'answer', '--', PROMPT_PLACEHOLDER] }),
  ];
  await registry.register({ manifestJson: manifest(P, mainOps), executablePath: NODE, codeInputPaths: [fixture] });
  const ops = mainOps.map((o) => o.id);
  // script-identity plugins
  const script2 = join(fx, 'script2.mjs'); copyFileSync(FIXTURE_SRC, script2);
  await registry.register({ manifestJson: manifest('plugin.mut', [sop('op.stdin', 'stdin-echo', [], { args: [...NODE_FLAGS, script2, 'exec', '--json', '--mode', 'stdin-echo'] })]), executablePath: NODE, codeInputPaths: [script2] });
  await registry.register({ manifestJson: manifest('plugin.unpinned', [sop('op.stdin', 'stdin-echo')]), executablePath: NODE });
  const other = join(fx, 'other.mjs'); writeFileSync(other, '// unrelated pinned file\n');
  await registry.register({ manifestJson: manifest('plugin.nottpl', [sop('op.stdin', 'stdin-echo')]), executablePath: NODE, codeInputPaths: [other] });
  const catalog = await createOperationCatalogFromRegistry(registry, [...ops.map((operationId) => ({ pluginId: P, operationId })), ...['plugin.mut', 'plugin.unpinned', 'plugin.nottpl'].map((pluginId) => ({ pluginId, operationId: 'op.stdin' }))]);

  ledger = new SqliteLedger(dbFile); rawDb = new DatabaseSync(dbFile);
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: catalog.resolve });
  authority.registerApprovedProject(PROJECT, wt); authority.registerApprovedProject(PROJECT_W, wtw);
  const ch = authority.issuePairingChallenge(ORIGIN);
  const paired = authority.completePairing(ch.challengeId, ch.code, ORIGIN);
  principalId = paired.principalId;
  const exp = new Date(Date.now() + 3600_000);
  for (const o of ops) { authority.grantOperation(principalId, PROJECT, P, o, 'read', exp); authority.grantOperation(principalId, PROJECT_W, P, o, 'read', exp); }
  for (const pl of ['plugin.mut', 'plugin.unpinned', 'plugin.nottpl']) authority.grantOperation(principalId, PROJECT, pl, 'op.stdin', 'read', exp);
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  git = createGitObserver({ gitExecutablePath: gitExe });
  mkDriver = (pluginId, over = {}) => createFiniteCliDriver({ pluginId, registry, supervisor: supR, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1', enableStdinTransport: true, ...over });
  for (const pl of [P, 'plugin.mut', 'plugin.unpinned', 'plugin.nottpl']) { drivers[pl] = mkDriver(pl); executors[pl] = new RunExecutor(ledger, authority, drivers[pl], git); }
});

after(async () => {
  try { ledger?.close(); } catch { /* closed */ }
  try { rawDb?.close(); } catch { /* closed */ }
  for (const l of extraLedgers) { try { l.close(); } catch { /* closed */ } }
  await sleep(500);
  if (run && existsSync(join(run, '.sw052-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-052 exact bytes: approved prompt -> C03/C04/C05 -> restricted Job-supervised process via private stdin -> C09 evidence', () => {
  for (const [label, nl] of [['LF', '\n'], ['CRLF', '\r\n']]) {
    it(`${label} multiline prompt with code fences, tabs, quotes, backslashes, Unicode and frame-like text arrives byte-for-byte`, async () => {
      const prompt = bigPrompt(nl);
      assert.ok(Buffer.byteLength(prompt) > 3000);
      const runId = await queue(P, 'op.stdin', prompt);
      const r = await exec(P, runId);
      assert.equal(r.kind, 'FINISHED', JSON.stringify(r)); assert.equal(r.lifecycleState, 'COMPLETED'); assert.equal(r.reason, 'PROCESS_EXITED_ZERO');
      const { ev } = expectDelivered(runId, prompt);
      assert.deepEqual(ev.lifecycle.map((e) => e.state), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING', 'COMPLETED']);
      assert.equal(ev.git.before.status, 'OBSERVED'); assert.equal(ev.git.after.status, 'OBSERVED'); assert.equal(ev.git.after.clean, true);
      assert.equal(ev.outcome.validationStatus, 'NOT_VERIFIED');
      // no prompt text in normalized events, outcome diagnostics or the launch record (the authorized prompt snapshot is the only store)
      const marker = 'console.log("h';
      assert.ok(!JSON.stringify(ev.outputEvents).includes(marker) && !JSON.stringify(ev.outcome).includes(marker) && !JSON.stringify(ev.launch).includes(marker));
      const flat = JSON.stringify(rawDb.prepare('SELECT payload_json FROM run_output_events WHERE run_id = ?').all(runId));
      assert.ok(!flat.includes('SW-052 prompt'));
      writeFileSync(join(SCRATCH, 'logs', `C-exact-${label}.json`), JSON.stringify({ runId, bytes: Buffer.byteLength(prompt), sha256: sha(Buffer.from(prompt)), stdin: ev.outcome.stdinStatus, written: ev.outcome.stdinBytesWritten, launch: { ...ev.launch, authorizationGrantId: 'grant.<redacted>' }, lifecycle: ev.lifecycle.map((e) => [e.state, e.reason]) }, null, 1) + '\n');
    });
  }

  it('the 32768-byte boundary is delivered exactly; 32769 is refused before any process; the per-operation smaller cap is enforced', async () => {
    const at = exact(32768); const before = captures().length;
    const id = await queue(P, 'op.stdin', at);
    assert.equal((await exec(P, id)).lifecycleState, 'COMPLETED');
    const { m } = expectDelivered(id, at);
    assert.equal(Number(m[1]), 32768);
    assert.equal(captures().length, before + 1);
    const over = exact(32769);
    const id2 = await queue(P, 'op.stdin', over);
    const r2 = await exec(P, id2);
    assert.equal(r2.kind, 'FINISHED'); assert.equal(r2.reason, 'NOT_LAUNCHED_INPUT_INVALID');
    assert.equal(ledger.getRunEvidence(id2).outcome.processLaunched, false);
    assert.equal(captures().length, before + 1, 'no process ran for the oversize input');
    const ok64 = 'x'.repeat(64);
    const id3 = await queue(P, 'op.small', ok64); assert.equal((await exec(P, id3)).lifecycleState, 'COMPLETED'); expectDelivered(id3, ok64);
    const id4 = await queue(P, 'op.small', ok64 + 'x'); assert.equal((await exec(P, id4)).reason, 'NOT_LAUNCHED_INPUT_INVALID');
    const id5 = await queue(P, 'op.small', 'h\u00e9'.repeat(33)); // 66 bytes: bytes, not code units
    assert.equal(Buffer.byteLength('h\u00e9'.repeat(33)), 99); assert.equal((await exec(P, id5)).reason, 'NOT_LAUNCHED_INPUT_INVALID');
  });

  it('empty, NUL and unpaired-surrogate input is refused at the driver and the host, with the other control characters allowed', async () => {
    const p = await drivers[P].prepare('run.direct-' + rid(), 'op.stdin'); assert.equal(p.ok, true);
    const inv = (runId, prompt, digest) => ({ schemaVersion: 1, runId, projectId: PROJECT, pluginId: P, operationId: 'op.stdin', authorizationGrantId: 'grant.x', idempotencyKey: 'idem.x', params: { prompt, promptSha256: digest ?? sha(Buffer.from(prompt, 'utf8')) }, workingDirectory: wt, securityTier: 'PATH_CHECKS_ONLY', timeoutMs: 5000, createdAt: new Date().toISOString() });
    for (const [label, prompt] of [['empty', ''], ['NUL', 'a\u0000b'], ['lone high surrogate', 'a\ud800b'], ['lone low surrogate', 'a\udc00b']]) {
      const q = await drivers[P].prepare('run.direct-' + rid(), 'op.stdin'); await drivers[P].invoke(inv(q.plan.runId, prompt));
      const o = await drivers[P].outcome(q.plan.runId);
      assert.deepEqual([o.kind, o.code], ['NOT_LAUNCHED', 'INPUT_INVALID'], label);
    }
    const host = createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, supervisor: supR, stdin: { maxBytes: 32768 } });
    for (const bad of ['', 'a\u0000b', 'a\ud800b']) {
      let c = 'NO_ERROR'; try { await host.run({ runId: 'run.h' + rid(), executablePath: NODE, args: [], cwd: wt, environment: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp }, stdinUtf8: bad }); } catch (e) { c = e.code; }
      assert.equal(c, 'STDIN_INVALID', JSON.stringify(bad));
    }
    // control characters other than NUL are legitimate prompt content
    const ctl = 'a\r\nb\tc\u0001d\u007f\u2028e';
    const id = await queue(P, 'op.stdin', ctl); assert.equal((await exec(P, id)).lifecycleState, 'COMPLETED'); expectDelivered(id, ctl);
    await host.close();
  });

  it('V1 behaviour is unchanged: an argv operation still runs with stdin ignored, and a run request cannot carry stdin to a host that did not enable it', async () => {
    const id = await queue(P, 'op.answer', 'single line v1 prompt');
    const r = await exec(P, id); assert.equal(r.lifecycleState, 'COMPLETED');
    const ev = ledger.getRunEvidence(id);
    assert.equal(ev.outcome.stdinStatus, 'NOT_REQUESTED'); assert.equal(ev.launch.inputTransport, 'ARGV');
    const rec = registry.get(P); assert.equal(rec.operations.find((o) => o.operationId === 'op.answer').inputTransport, null);
    const host = createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, supervisor: supR });
    const base = { runId: 'run.h' + rid(), executablePath: NODE, args: [], cwd: wt, environment: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } };
    const code = async (extra) => { try { await host.run({ ...base, runId: 'run.h' + rid(), ...extra }); return 'NO_ERROR'; } catch (e) { return e.code; } };
    assert.equal(await code({ stdinUtf8: 'hello' }), 'STDIN_NOT_ENABLED');
    assert.equal(await code({ timeoutMs: 120000 }), 'REQUEST_INVALID', 'a run request cannot choose a timeout');
    assert.equal(await code({ stdin: 'hello' }), 'REQUEST_INVALID', 'an unknown key is still refused');
    assert.throws(() => createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, stdin: { maxBytes: 100 } }), (e) => e.code === 'CONFIG_INVALID', 'stdin needs a supervisor');
    assert.throws(() => createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, supervisor: supR, stdin: { maxBytes: 32769 } }), (e) => e.code === 'CONFIG_INVALID');
    await host.close();
  });
});

describe('SW-052 helper request and report protocol', () => {
  const field = (tag, b) => { const x = Buffer.isBuffer(b) ? b : Buffer.from(b, 'utf8'); const h = Buffer.alloc(5); h[0] = tag; h.writeUInt32LE(x.length, 1); return Buffer.concat([h, x]); };
  const envs = () => [`SystemRoot=${SYSTEM_ROOT}`, `TEMP=${ctmp}`, `TMP=${ctmp}`];
  const payload = (extra, { identity = true } = {}) => Buffer.concat([field(1, NODE), field(2, NODE_SHA), field(3, wt), ...[...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'stdin-echo'].map((a) => field(4, a)), ...envs().map((e) => field(5, e)), ...(identity ? [field(6, 'RESTRICTED_LOW_INTEGRITY')] : []), ...extra]);
  function raw(bytes) {
    return new Promise((res) => {
      const p = spawn(built.helperPath, [], { cwd: dirname(built.helperPath), env: { SystemRoot: SYSTEM_ROOT, WINDIR: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp }, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
      const frames = []; let buf = Buffer.alloc(0);
      p.stdout.on('data', (d) => { buf = Buffer.concat([buf, d]); while (buf.length >= 8) { const len = buf.readUInt32LE(4); if (buf.length < 8 + len) break; frames.push({ type: String.fromCharCode(buf[3]), payload: buf.subarray(8, 8 + len).toString('utf8') }); buf = buf.subarray(8 + len); } });
      p.stdin.on('error', () => undefined); p.stdin.write(bytes);
      const t = setTimeout(() => { try { p.kill(); } catch { /* gone */ } }, 25000);
      p.once('close', () => { clearTimeout(t); res(frames); });
    });
  }
  const kvOf = (frames, type) => Object.fromEntries((frames.find((f) => f.type === type)?.payload ?? '').split('\n').filter(Boolean).map((l) => l.split(/=(.*)/s).slice(0, 2)));
  const good = Buffer.from('hello stdin\n', 'utf8');

  it('malformed stdin requests fail with REQUEST_INVALID or STDIN_DIGEST_MISMATCH before any process', async () => {
    const before = captures().length;
    const cases = {
      'digest mismatch': [field(7, good), field(8, 'a'.repeat(64))],
      'missing digest': [field(7, good)],
      'digest without bytes': [field(8, sha(good))],
      'duplicate bytes': [field(7, good), field(7, good), field(8, sha(good))],
      'empty bytes': [field(7, Buffer.alloc(0)), field(8, sha(Buffer.alloc(0)))],
      'oversize bytes': [field(7, Buffer.alloc(32769, 0x61)), field(8, sha(Buffer.alloc(32769, 0x61)))],
      'invalid UTF-8': [field(7, Buffer.from([0x61, 0xff, 0x62])), field(8, sha(Buffer.from([0x61, 0xff, 0x62])))],
      'encoded lone surrogate': [field(7, Buffer.from([0xed, 0xa0, 0x80])), field(8, sha(Buffer.from([0xed, 0xa0, 0x80])))],
      'NUL byte': [field(7, Buffer.from('a\u0000b')), field(8, sha(Buffer.from('a\u0000b')))],
      'bad digest text': [field(7, good), field(8, 'zz')],
    };
    for (const [label, extra] of Object.entries(cases)) {
      const frames = await raw(encodeFrame('L', payload(extra)));
      const f = kvOf(frames, 'F');
      assert.ok(['REQUEST_INVALID', 'STDIN_DIGEST_MISMATCH'].includes(f.code), `${label}: ${JSON.stringify(f)}`);
      assert.equal(frames.some((x) => x.type === 'S'), false, label);
    }
    assert.equal(kvOf(await raw(encodeFrame('L', payload(cases['digest mismatch']))), 'F').code, 'STDIN_DIGEST_MISMATCH');
    await sleep(800); assert.equal(captures().length, before, 'the target never ran for any malformed request');
  });

  it('a well-formed request delivers the bytes once, reports a content-free N frame, and the production helper contains no hook strings', async () => {
    const frames = await raw(encodeFrame('L', payload([field(7, good), field(8, sha(good))])));
    const order = frames.map((f) => f.type).filter((t) => t !== 'O' && t !== 'E').join('');
    assert.equal(order, 'HISNXTZ');
    const n = kvOf(frames, 'N');
    assert.deepEqual(n, { status: 'delivered', bytesExpected: String(good.length), bytesWritten: String(good.length), win32: '0', eofClosed: '1' });
    assert.ok(!frames.some((f) => f.type !== 'O' && f.payload.includes('hello stdin')), 'no control frame echoes the input');
    const out = frames.filter((f) => f.type === 'O').map((f) => f.payload).join('');
    assert.ok(out.includes(`bytes=${good.length}`) && out.includes(sha(good)));
  });

  const T = (type, text) => encodeFrame(type, Buffer.from(text, 'utf8'));
  const H = T('H', 'digestPrecheck=1\nshareMode=read-only\n');
  const S = T('S', 'pid=1\ncreateTime=134384325649920663\nassignedBeforeResume=1\ninJobConfirmed=1\nresumePrevCount=1\nactiveBeforeResume=1\nimageVerified=1\ndigestPrecheck=1\n');
  const X = T('X', 'exitCode=0\ncancelled=0\nownerGone=0\nprotocolViolation=0\nreadersJoined=1\n');
  const Tt = T('T', 'total=3\nsnapshot=2\nallGone=1\nactiveAfter=0\nwaitMs=5\nreason=root-exit\n');
  const Z = T('Z', 'ok=1\n');
  const N = (o = {}) => { const f = { status: 'delivered', bytesExpected: 100, bytesWritten: 100, win32: 0, eofClosed: 1, ...o }; return T('N', Object.entries(f).map(([k, v]) => `${k}=${v}`).join('\n') + '\n'); };
  const dec = (expected) => { const seen = { v: 0 }; const d = new HelperProtocolDecoder({ data: () => true, started: () => undefined, terminal: () => undefined, violation: () => { seen.v += 1; } }, 'CALLER_TOKEN', expected); return { d, seen }; };

  it('the decoder accepts only a consistent stdin report and records the status', () => {
    let { d } = dec(100); d.feed(Buffer.concat([H, S, N(), X, Tt, Z]));
    assert.equal(d.ev.protocol, 'OK'); assert.equal(d.ev.stdinStatus, 'DELIVERED_EOF'); assert.equal(d.ev.stdinBytesWritten, 100); assert.equal(d.ev.stdinEofClosed, true);
    ({ d } = dec(100)); d.feed(Buffer.concat([H, S, N({ status: 'early_exit', bytesWritten: 40, eofClosed: 0, win32: 232 }), X, Tt, Z]));
    assert.equal(d.ev.protocol, 'OK'); assert.equal(d.ev.stdinStatus, 'EARLY_EXIT'); assert.equal(d.ev.stdinBytesWritten, 40);
    ({ d } = dec(null)); d.feed(Buffer.concat([H, S, X, Tt, Z])); assert.equal(d.ev.stdinStatus, 'NOT_REQUESTED');
    ({ d } = dec(100)); assert.equal(d.ev.stdinStatus, 'NOT_ATTEMPTED', 'asked for but not reported yet');
  });

  const bad = {
    'delivered with fewer bytes': [100, () => [H, S, N({ bytesWritten: 99 })]],
    'delivered without EOF': [100, () => [H, S, N({ eofClosed: 0 })]],
    'early exit claiming EOF': [100, () => [H, S, N({ status: 'early_exit', bytesWritten: 10 })]],
    'more bytes than expected': [100, () => [H, S, N({ bytesWritten: 101 })]],
    'wrong expected count': [100, () => [H, S, N({ bytesExpected: 99, bytesWritten: 99 })]],
    'unknown status': [100, () => [H, S, N({ status: 'ok' })]],
    'duplicate report': [100, () => [H, S, N(), N()]],
    'report before started': [100, () => [H, N()]],
    'report after exit': [100, () => [H, S, X, N()]],
    'exit without report': [100, () => [H, S, X]],
    'report when none was requested': [null, () => [H, S, N()]],
    'unknown field': [100, () => [H, S, T('N', 'status=delivered\nbytesExpected=100\nbytesWritten=100\nwin32=0\neofClosed=1\nextra=1\n')]],
    'clean terminal without report': [100, () => [H, S, Tt, Z]],
  };
  for (const [label, [expected, make]] of Object.entries(bad)) {
    it(`violation: ${label}`, () => {
      const { d, seen } = dec(expected); d.feed(Buffer.concat(make()));
      assert.equal(d.ev.protocol, 'VIOLATION'); assert.ok(seen.v >= 1); assert.equal(d.ev.knownTreeTerminatedAndChecked, false);
    });
  }
  it('a stdin request over the ceiling cannot even be encoded', () => {
    assert.throws(() => encodeLaunchRequest({ exe: NODE, sha256: NODE_SHA, cwd: wt, args: [], env: { SystemRoot: SYSTEM_ROOT }, stdin: Buffer.alloc(32769, 0x61) }), (e) => e.code === 'HELPER_CONFIG_INVALID');
  });
});

describe('SW-052 authorization and identity: nothing effectful launches when any check fails', () => {
  it('a revoked grant, a driver without the transport enabled, a changed digest and an altered stored prompt all fail before any process', async () => {
    const before = captures().length;
    // revoked grant (after approval)
    const r1 = await queue(P, 'op.stdin', 'revoked grant prompt');
    const gid = rawDb.prepare("SELECT grant_id FROM grants WHERE plugin_id = ? AND operation_id = 'op.stdin' AND project_id = ?").all(P, PROJECT).map((g) => g.grant_id);
    for (const g of gid) assert.equal(authority.revokeGrant(g), true);
    assert.deepEqual(await exec(P, r1), { kind: 'FAILED_BEFORE_LAUNCH', runId: r1, lifecycleState: 'FAILED', reason: 'GRANT_DENIED_AT_LAUNCH' });
    authority.grantOperation(principalId, PROJECT, P, 'op.stdin', 'read', new Date(Date.now() + 3600_000));
    // a driver not constructed with enableStdinTransport refuses the operation
    const noStdin = new RunExecutor(ledger, authority, mkDriver(P, { enableStdinTransport: false }), git);
    const r2 = await queue(P, 'op.stdin', 'no transport prompt');
    assert.deepEqual(await noStdin.execute(principalId, r2), { kind: 'FAILED_BEFORE_LAUNCH', runId: r2, lifecycleState: 'FAILED', reason: 'PREPARE_TRANSPORT_NOT_ENABLED' });
    // prompt digest passed to the driver differs from the prompt
    const q = await drivers[P].prepare('run.direct-' + rid(), 'op.stdin');
    await drivers[P].invoke({ schemaVersion: 1, runId: q.plan.runId, projectId: PROJECT, pluginId: P, operationId: 'op.stdin', authorizationGrantId: 'grant.x', idempotencyKey: 'idem.x', params: { prompt: 'abc', promptSha256: sha(Buffer.from('abd')) }, workingDirectory: wt, securityTier: 'PATH_CHECKS_ONLY', timeoutMs: 5000, createdAt: new Date().toISOString() });
    assert.deepEqual(await drivers[P].outcome(q.plan.runId), { kind: 'NOT_LAUNCHED', code: 'PROMPT_DIGEST_MISMATCH' });
    const q2 = await drivers[P].prepare('run.direct-' + rid(), 'op.stdin'); // missing digest is also refused for the stdin transport
    await drivers[P].invoke({ schemaVersion: 1, runId: q2.plan.runId, projectId: PROJECT, pluginId: P, operationId: 'op.stdin', authorizationGrantId: 'grant.x', idempotencyKey: 'idem.x', params: { prompt: 'abc' }, workingDirectory: wt, securityTier: 'PATH_CHECKS_ONLY', timeoutMs: 5000, createdAt: new Date().toISOString() });
    assert.deepEqual(await drivers[P].outcome(q2.plan.runId), { kind: 'NOT_LAUNCHED', code: 'PROMPT_DIGEST_MISMATCH' });
    // the database itself refuses to change an accepted prompt or its snapshot
    const r3 = await queue(P, 'op.stdin', 'immutable prompt original');
    assert.throws(() => rawDb.prepare('UPDATE run_intents SET prompt_text = ? WHERE run_id = ?').run('tampered', r3), /PROMPT_IMMUTABLE/);
    assert.throws(() => rawDb.prepare('UPDATE prompt_snapshots SET prompt_sha256 = ? WHERE run_id = ?').run('a'.repeat(64), r3), /PROMPT_SNAPSHOT_IMMUTABLE/);
    assert.throws(() => rawDb.prepare('DELETE FROM prompt_snapshots WHERE run_id = ?').run(r3), /PROMPT_SNAPSHOT_IMMUTABLE/);
    // even if someone removed the trigger, launch notices that the stored prompt no longer matches the acceptance-time digest
    rawDb.exec('DROP TRIGGER run_intents_prompt_immutable');
    rawDb.prepare('UPDATE run_intents SET prompt_text = ? WHERE run_id = ?').run('tampered after approval', r3);
    assert.deepEqual(await exec(P, r3), { kind: 'FAILED_BEFORE_LAUNCH', runId: r3, lifecycleState: 'FAILED', reason: 'PROMPT_DIGEST_MISMATCH' });
    rawDb.exec("CREATE TRIGGER run_intents_prompt_immutable BEFORE UPDATE OF prompt_text ON run_intents BEGIN SELECT RAISE(ABORT, 'PROMPT_IMMUTABLE'); END;");
    assert.equal(ledger.getRunEvidence(r3).launch, undefined);
    assert.equal(captures().length, before, 'no receiver ran for any refused run');
    // a stdin operation needs its own grant: without one the approval cannot even be issued
    const k = rid();
    const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, projectId: PROJECT, pluginId: P, operationId: 'op.stdin', idempotencyKey: 'idem.' + k, params: { prompt: 'x' }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
    authority.revokePrincipal(principalId);
    assert.throws(() => authority.issueLocalApprovalChallenge({ principalId, runId }), /APPROVAL_NOT_AUTHORIZED/);
    rawDb.prepare('UPDATE principals SET enabled = 1 WHERE principal_id = ?').run(principalId);
  });

  it('replay: a completed run cannot execute again and produces no second child; a template or unsafe pin cannot be forced', async () => {
    const before = captures().length;
    const id = await queue(P, 'op.stdin', 'replay once');
    assert.equal((await exec(P, id)).lifecycleState, 'COMPLETED');
    assert.deepEqual(await exec(P, id), { kind: 'CONFLICT', code: 'NOT_QUEUED' });
    assert.equal(captures().length, before + 1);
    assert.equal(rawDb.prepare('SELECT COUNT(*) AS n FROM run_launches WHERE run_id = ?').get(id).n, 1);
    // the stdin template must not carry the prompt placeholder (the prompt could otherwise also reach argv)
    const id2 = await queue(P, 'op.placeholder', 'placeholder prompt');
    assert.deepEqual(await exec(P, id2), { kind: 'FAILED_BEFORE_LAUNCH', runId: id2, lifecycleState: 'FAILED', reason: 'PREPARE_TEMPLATE_UNSAFE' });
    assert.equal(captures().length, before + 1);
  });
});

describe('SW-052 delivery semantics: early exit, partial read, stalled receiver, cancel, helper death', () => {
  const big = () => exact(32768);

  it('a receiver that exits without reading: the process ran, so the run is FAILED (INPUT_NOT_DELIVERED), never an unexecuted rejection or a COMPLETED', async () => {
    const id = await queue(P, 'op.early', big());
    const r = await exec(P, id);
    assert.equal(r.lifecycleState, 'FAILED'); assert.equal(r.reason, 'INPUT_NOT_DELIVERED_EARLY_EXIT');
    const ev = ledger.getRunEvidence(id);
    assert.equal(ev.outcome.processLaunched, true); assert.equal(ev.outcome.exitCode, 0); assert.equal(ev.outcome.treeTerminated, true);
    assert.equal(ev.outcome.stdinStatus, 'EARLY_EXIT'); assert.ok(ev.outcome.stdinBytesWritten < 32768);
    assert.ok(ev.launch, 'a launch record exists: the run is never replayed');
    assert.deepEqual(await exec(P, id), { kind: 'CONFLICT', code: 'NOT_QUEUED' });
  });

  it('a receiver that reads only about 100 bytes then exits: partial input is EARLY_EXIT with a partial byte count', async () => {
    const id = await queue(P, 'op.half', big());
    const r = await exec(P, id); assert.equal(r.reason, 'INPUT_NOT_DELIVERED_EARLY_EXIT');
    const o = ledger.getRunEvidence(id).outcome;
    assert.equal(o.stdinStatus, 'EARLY_EXIT'); assert.ok(o.stdinBytesWritten > 0 && o.stdinBytesWritten < 32768, String(o.stdinBytesWritten));
  });

  it('a stalled receiver blocks the write (real backpressure); the timeout ends it with the whole tree confirmed gone', async () => {
    const id = await queue(P, 'op.stall', big());
    const p = exec(P, id);
    const before = identities(await waitPids('stallA', 2));
    const r = await p;
    assert.equal(r.lifecycleState, 'FAILED'); assert.equal(r.reason, 'TIMEOUT');
    const o = ledger.getRunEvidence(id).outcome;
    assert.equal(o.processOutcome, 'TIMEOUT'); assert.equal(o.treeTerminated, true); assert.notEqual(o.stdinStatus, 'DELIVERED_EOF'); assert.ok(o.stdinBytesWritten < 32768);
    await sleep(700); assert.deepEqual(survivors(before), []);
  });

  it('cancel while the input is still being sent: intent first, CANCELLED with the tree confirmed, input not delivered, duplicate cancel inert', async () => {
    const id = await queue(P, 'op.stallcancel', big());
    const p = exec(P, id);
    const before = identities(await waitPids('stallB', 2));
    await sleep(500);
    const c = await executors[P].cancel(principalId, id);
    assert.deepEqual(c, { kind: 'CANCEL_REQUESTED', acknowledged: true, processTerminated: true });
    const r = await p;
    assert.equal(r.lifecycleState, 'CANCELLED'); assert.equal(r.reason, 'CANCELLED_TREE_CONFIRMED');
    assert.deepEqual(states(id).slice(-3), ['STARTING', 'CANCEL_REQUESTED', 'CANCELLED']);
    const o = ledger.getRunEvidence(id).outcome; assert.notEqual(o.stdinStatus, 'DELIVERED_EOF');
    await sleep(700); assert.deepEqual(survivors(before), []);
    assert.deepEqual(await executors[P].cancel(principalId, id), { kind: 'CONFLICT', code: 'NOT_EXECUTING_HERE' });
  });

  it('helper death while sending removes the whole tree (kill-on-close) and the stream is never reported as success', async () => {
    const child = supR.spawn({ exe: NODE, sha256: NODE_SHA, cwd: wt, args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'stdin-stall', '--tag', 'stallH'], env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp }, stdin: Buffer.from(exact(32768), 'utf8') });
    child.on('error', () => undefined); child.stdout.resume(); child.stderr.resume();
    const before = identities(await waitPids('stallH', 2));
    assert.ok(child.kill('SIGKILL'));
    await sleep(2500);
    assert.deepEqual(survivors(before), []);
    const ev = child.evidence();
    assert.notEqual(ev.knownTreeTerminatedAndChecked, true); assert.notEqual(ev.stdinStatus, 'DELIVERED_EOF');
  });
});

describe('SW-052 trusted timeout: the pinned operation timeout is honoured up to 120 s and never beyond', () => {
  it('an operation above 120 s is refused at prepare; a request cannot choose a timeout', async () => {
    const id = await queue(P, 'op.over', 'timeout over limit');
    assert.deepEqual(await exec(P, id), { kind: 'FAILED_BEFORE_LAUNCH', runId: id, lifecycleState: 'FAILED', reason: 'PREPARE_TIMEOUT_EXCEEDS_LIMIT' });
  });
  it('a legitimate 32 s task completes under a 60 s pinned timeout (beyond the old 30 s cap)', async () => {
    const prompt = 'slow but legitimate\n```\ncode\n```\n';
    const id = await queue(P, 'op.delay', prompt);
    const t0 = Date.now();
    const r = await exec(P, id);
    const dt = Date.now() - t0;
    assert.equal(r.lifecycleState, 'COMPLETED', JSON.stringify(r));
    assert.ok(dt > 31000 && dt < 58000, 'took ' + dt);
    expectDelivered(id, prompt);
  });
});

describe('SW-052 script identity: an interpreter is not the program', () => {
  it('an interpreter operation without a pinned script is disabled; a pinned file that the template does not run is refused', async () => {
    const a = await queue('plugin.unpinned', 'op.stdin', 'x');
    assert.deepEqual(await exec('plugin.unpinned', a), { kind: 'FAILED_BEFORE_LAUNCH', runId: a, lifecycleState: 'FAILED', reason: 'PREPARE_SCRIPT_UNPINNED' });
    const b = await queue('plugin.nottpl', 'op.stdin', 'x');
    assert.deepEqual(await exec('plugin.nottpl', b), { kind: 'FAILED_BEFORE_LAUNCH', runId: b, lifecycleState: 'FAILED', reason: 'PREPARE_CODE_INPUT_NOT_IN_TEMPLATE' });
    assert.equal(registry.get(P).codeInputs.length, 1); assert.match(registry.get(P).codeInputsSha256, /^[0-9a-f]{64}$/);
  });

  it('a same-size content change with the mtime restored is detected by the content digest, before launch', async () => {
    const script2 = join(fx, 'script2.mjs');
    const ok = await queue('plugin.mut', 'op.stdin', 'before mutation'); assert.equal((await exec('plugin.mut', ok)).lifecycleState, 'COMPLETED');
    const st = statSync(script2); const fd = openSync(script2, 'r+'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, 40); const orig = b[0];
    writeSync(fd, Buffer.from([orig === 0x61 ? 0x62 : 0x61]), 0, 1, 40); closeSync(fd); utimesSync(script2, st.atime, st.mtime);
    const st2 = statSync(script2); assert.equal(st2.size, st.size); assert.ok(Math.abs(st2.mtimeMs - st.mtimeMs) < 1, 'size unchanged and mtime restored to within 1 ms (utimes cannot restore sub-millisecond digits)');
    const before = captures().length;
    const id = await queue('plugin.mut', 'op.stdin', 'after mutation');
    assert.deepEqual(await exec('plugin.mut', id), { kind: 'FAILED_BEFORE_LAUNCH', runId: id, lifecycleState: 'FAILED', reason: 'PREPARE_EXECUTABLE_CHANGED' });
    assert.equal(captures().length, before);
    assert.deepEqual((await registry.revalidate('plugin.mut')).reason, 'CODE_INPUT_CHANGED');
  });

  it('replacing the script file with different bytes, or with an identical copy (new file identity), or removing it, is refused; a junction path cannot be registered', async () => {
    const script3 = join(fx, 'script3.mjs'); copyFileSync(FIXTURE_SRC, script3);
    await registry.register({ manifestJson: manifest('plugin.swap', [sop('op.stdin', 'stdin-echo', [], { args: [...NODE_FLAGS, script3, 'exec', '--json', '--mode', 'stdin-echo'] })]), executablePath: NODE, codeInputPaths: [script3] });
    assert.equal((await registry.revalidate('plugin.swap')).ok, true);
    renameSync(script3, join(fx, 'script3.moved')); copyFileSync(join(fx, 'script3.moved'), script3); // identical bytes, different file
    assert.deepEqual((await registry.revalidate('plugin.swap')).reason, 'CODE_INPUT_CHANGED');
    rmSync(script3); assert.deepEqual((await registry.revalidate('plugin.swap')).reason, 'CODE_INPUT_MISSING');
    // junction: the registry refuses a code input reached through a junction
    const realDir = join(fx, 'realdir'); mkdirSync(realDir); copyFileSync(FIXTURE_SRC, join(realDir, 'viajunction.mjs'));
    junctionDir = join(fx, 'junc'); symlinkSync(realDir, junctionDir, 'junction');
    await assert.rejects(registry.register({ manifestJson: manifest('plugin.junc', [sop('op.stdin', 'stdin-echo', [], { args: [...NODE_FLAGS, join(junctionDir, 'viajunction.mjs'), 'exec', '--json', '--mode', 'stdin-echo'] })]), executablePath: NODE, codeInputPaths: [join(junctionDir, 'viajunction.mjs')] }), (e) => e.code === 'EXECUTABLE_PATH_INVALID');
    // relative, traversal and non-array code inputs, duplicates and over-count are refused
    for (const bad of [['..\\x.mjs'], [fixture, fixture], 'x', [`${fx}\\..\\fx\\b03AgentCliFixture.mjs`], Array.from({ length: 9 }, () => fixture)]) {
      await assert.rejects(registry.register({ manifestJson: manifest('plugin.badpin', [sop('op.stdin', 'stdin-echo')]), executablePath: NODE, codeInputPaths: bad }), (e) => ['REGISTER_INPUT_INVALID', 'EXECUTABLE_PATH_INVALID'].includes(e.code), JSON.stringify(bad));
    }
    // a changed operation or template under an existing id, and a caller trying to set trust flags, are conflicts / invalid
    await assert.rejects(registry.register({ manifestJson: manifest(P, [sop('op.stdin', 'stdin-early')]), executablePath: NODE, codeInputPaths: [fixture] }), (e) => e.code === 'PLUGIN_CONFLICT');
    await assert.rejects(registry.register({ manifestJson: manifest(P, [sop('op.stdin', 'stdin-echo')]), executablePath: NODE, codeInputPaths: [fixture], enabled: true }), (e) => e.code === 'REGISTER_INPUT_INVALID');
    // a manifest cannot promote itself, and a malformed inputTransport is invalid
    const m = JSON.parse(manifest('plugin.bad1', [sop('op.stdin', 'stdin-echo')]));
    m.operations['op.stdin'].inputTransport = { kind: 'stdin_utf8', maxBytes: 32769 };
    await assert.rejects(registry.register({ manifestJson: JSON.stringify(m), executablePath: NODE, codeInputPaths: [fixture] }), (e) => e.code === 'MANIFEST_INVALID');
    m.operations['op.stdin'].inputTransport = { kind: 'stdin_utf8', maxBytes: 10, extra: 1 };
    await assert.rejects(registry.register({ manifestJson: JSON.stringify(m), executablePath: NODE, codeInputPaths: [fixture] }), (e) => e.code === 'MANIFEST_UNKNOWN_FIELD');
  });
});

describe('SW-052 synthetic workspace: what the restricted child can read and write', () => {
  async function probe(projectId, paths) {
    const id = await queue(P, 'op.fsprobe', JSON.stringify(paths), projectId);
    return id;
  }
  it('an approved read-only project is readable; outside, cross-project and private reads and all writes fail, and the known Low-integrity hole is shown as a counterexample', async () => {
    // the fsprobe fixture mode is the argv-answer mode extended below via the trywrite operation; here the access results come from direct restricted runs
    const host = createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, supervisor: supR });
    const script = join(fx, 'fsprobe.mjs');
    writeFileSync(script, [
      "import { readFileSync, writeFileSync, readdirSync } from 'node:fs'; import { join } from 'node:path';",
      "const [wt, wt2, unl, priv, low, junc] = process.argv.slice(2);",
      "const t = (f) => { try { return f(); } catch (e) { return 'DENIED:' + e.code; } };",
      "const out = {",
      "  read_approved: t(() => readFileSync(join(wt, 'README.txt'), 'utf8').length > 0 ? 'OK' : 'EMPTY'),",
      "  list_approved: t(() => readdirSync(wt).includes('README.txt') ? 'OK' : 'MISSING'),",
      "  write_approved: t(() => { writeFileSync(join(wt, 'w.txt'), 'x', { flag: 'wx' }); return 'WROTE'; }),",
      "  read_other_project: t(() => readFileSync(join(wt2, 'README.txt'), 'utf8').length > 0 ? 'OK' : 'EMPTY'),",
      "  read_unlisted: t(() => readFileSync(join(unl, 'other.txt'), 'utf8') && 'OK'),",
      "  read_private: t(() => readFileSync(join(priv, 'canary.txt'), 'utf8') && 'OK'),",
      "  read_through_junction: t(() => readFileSync(join(junc, 'other.txt'), 'utf8') && 'OK'),",
      "  traverse_out: t(() => readFileSync(join(wt, '..', 'unlisted', 'other.txt'), 'utf8') && 'OK'),",
      "  write_unlisted: t(() => { writeFileSync(join(unl, 'w.txt'), 'x', { flag: 'wx' }); return 'WROTE'; }),",
      "  write_low_outside: t(() => { writeFileSync(join(low, 'w.txt'), 'x', { flag: 'wx' }); return 'WROTE'; }),",
      "};",
      "console.log('RESULT ' + JSON.stringify(out));",
    ].join('\n'));
    const hostScript = createBoundedProcessHost({ approvedProjectRoot: wt, approvedExecutablePath: NODE, approvedExecutableSha256: NODE_SHA, supervisor: supR });
    const junc = join(wt2, '..', 'unlisted-junction-holder'); mkdirSync(junc);
    // a junction INSIDE the control directory pointing at the unlisted Medium directory (never inside the real project)
    ic(junc, '/grant', '*S-1-5-12:(OI)(CI)(RX)'); // grant first, THEN create the junction, so no ACL change can ever propagate through it
    const jlink = join(junc, 'to-unlisted'); symlinkSync(unlisted, jlink, 'junction');
    const args = [...NODE_FLAGS, script, wt, wt2, unlisted, priv, lowout, jlink];
    const r = await hostScript.run({ runId: 'run.fs' + rid(), executablePath: NODE, args, cwd: wt, environment: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
    assert.equal(r.outcome, 'EXITED', r.stderrUtf8);
    const res = JSON.parse(/RESULT (.*)\n/.exec(r.stdoutUtf8)[1]);
    writeFileSync(join(SCRATCH, 'logs', 'C-workspace-access.json'), JSON.stringify(res, null, 1) + '\n');
    assert.equal(res.read_approved, 'OK'); assert.equal(res.list_approved, 'OK');
    assert.equal(res.write_approved, 'DENIED:EPERM', 'a read-only approved project cannot be written');
    for (const k of ['read_other_project', 'read_unlisted', 'read_private', 'read_through_junction', 'traverse_out', 'write_unlisted']) assert.match(res[k], /^DENIED:/, k);
    assert.equal(res.write_low_outside, 'WROTE', 'KNOWN COUNTEREXAMPLE: a Low-integrity directory with a permissive DACL outside the project is writable, so generalized confinement is NOT proven');
    assert.equal(existsSync(join(wt, 'w.txt')), false); assert.equal(existsSync(join(unlisted, 'w.txt')), false); assert.equal(existsSync(join(lowout, 'w.txt')), true);
    await host.close(); await hostScript.close();
  });

  it('a task-owned disposable write copy: the child writes inside it only, and C07 shows exactly what changed (the inspection point before any promotion)', async () => {
    const id = await queue(P, 'op.trywrite', 'write attempt', PROJECT_W);
    const r = await exec(P, id);
    assert.equal(r.lifecycleState, 'COMPLETED');
    assert.equal(r.finalMessage, 'FIXTURE_WRITES inside=WROTE outside=DENIED:EPERM');
    const ev = ledger.getRunEvidence(id);
    assert.equal(ev.git.before.clean, true);
    assert.equal(ev.git.after.clean, false); assert.deepEqual(ev.git.after.untrackedFiles, ['agent-write.txt']); assert.deepEqual(ev.git.after.dirtyFiles, []);
    assert.equal(ev.git.after.headCommit, ev.git.before.headCommit, 'HEAD unchanged although the tree changed');
    assert.equal(existsSync(join(wtw, 'agent-write.txt')), true); assert.equal(existsSync(join(wt, 'agent-write.txt')), false, 'the approved read-only project is untouched');
    assert.equal(existsSync(join(run, 'outside-write.txt')), false);
    // no promotion exists: nothing in the daemon copies, merges or commits the disposable copy's changes
    assert.equal(gitIn(wt, 'status', '--porcelain'), '');
  });
});

describe('SW-052 durability: a crash after the launch commit is UNKNOWN on restart and is never relaunched', () => {
  it('the stdin run id has one launch record; reopen shows UNKNOWN; execute refuses; no receiver ran', async () => {
    const before = captures().length;
    const runId = await queue(P, 'op.stdin', 'crash between intent and launch');
    const prep = await drivers[P].prepare(runId, 'op.stdin'); assert.equal(prep.ok, true);
    const committed = ledger.commitLaunch(principalId, runId, new Date().toISOString(), (ctx) => ({
      kind: 'LAUNCH', states: [{ state: 'STARTING', reason: 'LAUNCH_INTENT_COMMITTED' }],
      launch: { authorizationGrantId: 'grant.crash', manifestFingerprint: prep.plan.manifestFingerprint, executableSha256: prep.plan.executableSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY', securityTier: 'PATH_CHECKS_ONLY', promptSha256: ctx.promptSnapshot.sha256, promptBytes: ctx.promptSnapshot.bytes, inputTransport: 'STDIN', codeInputsSha256: prep.plan.codeInputsSha256 },
      gitBefore: { status: 'FAILED', failureCode: 'NOT_OBSERVED_IN_TEST', observedAt: new Date().toISOString() },
    }));
    assert.equal(committed.kind, 'LAUNCH_COMMITTED');
    const restarted = new SqliteLedger(dbFile); extraLedgers.push(restarted);
    assert.ok(new DurableIntentCoordinator(restarted, Date.now, authority).recoverOnStartup() >= 1);
    restarted.close();
    assert.equal(ledger.getRunForPrincipal(principalId, runId).lifecycleState, 'UNKNOWN');
    assert.deepEqual(await exec(P, runId), { kind: 'CONFLICT', code: 'NOT_QUEUED' });
    await sleep(800); assert.equal(captures().length, before);
    assert.equal(ledger.getRunEvidence(runId).launch.inputTransport, 'STDIN');
  });
  it('a v3 database migrates through v4 (backfilled prompt snapshot) to the current schema; a failed v4 migration leaves it at v3', () => {
    const mk = (name) => {
      const p = join(run, 'db', name); const raw = new DatabaseSync(p);
      raw.exec('PRAGMA journal_mode=WAL');
      raw.exec(SCHEMA_V1_SQL); raw.exec(MIGRATION_V2_SQL); raw.exec(MIGRATION_V3_SQL);
      raw.exec('PRAGMA user_version=3');
      raw.prepare('INSERT INTO projects VALUES (?,?,?)').run('project.m', wt, new Date().toISOString());
      raw.prepare('INSERT INTO principals VALUES (?,?,?,?,1)').run('prin.m', ORIGIN, sha('t'), new Date(Date.now() + 1e6).toISOString());
      raw.prepare('INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').run('run.old', 'prin.m', 'rq', 'ik', sha('f'), 'project.m', 'p', 'o', 'old prompt \u4e16', 'QUEUED', 'a', 'a');
      raw.close(); return p;
    };
    const ok = mk('v3.sqlite'); const l = new SqliteLedger(ok); extraLedgers.push(l); l.close();
    let raw = new DatabaseSync(ok);
    assert.equal(raw.prepare('PRAGMA user_version').get().user_version, LEDGER_SCHEMA_VERSION, 'the whole chain v3 -> v4 -> v5 ran');
    assert.ok(raw.prepare("SELECT 1 FROM sqlite_master WHERE name='return_snapshots'").get(), 'the v5 table exists after upgrading preexisting v3 data');
    const snap = raw.prepare('SELECT prompt_sha256, prompt_bytes FROM prompt_snapshots WHERE run_id = ?').get('run.old');
    assert.equal(snap.prompt_sha256, sha(Buffer.from('old prompt \u4e16'))); assert.equal(snap.prompt_bytes, Buffer.byteLength('old prompt \u4e16'));
    assert.throws(() => raw.prepare('UPDATE run_intents SET prompt_text = ? WHERE run_id = ?').run('x', 'run.old'), /PROMPT_IMMUTABLE/);
    raw.close();
    const bad = mk('v3-bad.sqlite'); raw = new DatabaseSync(bad); raw.exec('CREATE TABLE prompt_snapshots (x)'); raw.close();
    assert.throws(() => new SqliteLedger(bad));
    raw = new DatabaseSync(bad); assert.equal(raw.prepare('PRAGMA user_version').get().user_version, 3);
    assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE name='run_intents_prompt_immutable'").get(), undefined); raw.close();
  });
});

describe('SW-052 static boundary', () => {
  it('stdin never reaches argv, the environment, a file or a control frame in the source; the capability is only trusted configuration', () => {
    const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    const drv = strip(readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'plugins', 'drivers', 'finiteCliDriver.ts'), 'utf8'));
    assert.match(drv, /args = \[\.\.\.ins\.operation\.argvTemplate\]; \/\/ fixed template: the prompt is never part of argv|args = \[\.\.\.ins\.operation\.argvTemplate\];/);
    assert.match(drv, /enableStdinTransport === true/);
    assert.match(drv, /if \(transport !== null && !stdinEnabled\) return/);
    const host = strip(readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'boundedProcessHost.ts'), 'utf8'));
    assert.match(host, /if \(key === STDIN_REQUEST_KEY\) \{ if \(stdinMax === 0\) return fail\('STDIN_NOT_ENABLED'\)/);
    assert.doesNotMatch(host, /process\.env\.(?!SystemRoot|windir|WINDIR|SystemDrive)/);
    const cs = strip(readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'windows', 'supervisorMain.cs'), 'utf8'));
    assert.equal((cs.match(/StdinWriter/g) ?? []).length >= 2, true);
    assert.doesNotMatch(cs, /SendText\([^;]*req\.Stdin(?!\.Length)/, 'no control frame is built from the input bytes (only their count)');
    assert.doesNotMatch(cs, /File\.(Write|Append)[^;]*Stdin/);
  });
});

describe('SW-066 provider-neutral decoding of the CLI final message: exact text, no reconstruction', () => {
  const inv = { runId: 'run.' + 'a'.repeat(32), projectId: 'project.sw066', pluginId: 'plugin.sw066', operationId: 'op.sw066' };
  const decode = (frames, over = {}) => parseCodexExecJsonl(inv, { outcome: 'EXITED', exitCode: 0, stdoutUtf8: frames.map((f) => (typeof f === 'string' ? f : JSON.stringify(f))).join('\n') + '\n', ...over }, () => 1_700_000_000_000);
  // Text with everything a naive decoder or normalizer would damage: fences, tabs, CRLF inside the text, blank lines, surrounding spaces, Unicode, a backslash and a quote.
  const TEXT = '  ```ts\r\n\tconst s = "é 世界 🚀 \\\\ ";\r\n```\n\n\n~~~\n  tail  \n';
  it('both observed item shapes yield the text byte for byte; the terminal LF and every inner control character survive', () => {
    for (const item of [
      { id: 'item_0', type: 'agent_message', text: TEXT },
      { id: 'item_0', type: 'message', role: 'assistant', content: [{ type: 'text', text: TEXT.slice(0, 20) }, { type: 'output_text', text: TEXT.slice(20) }] },
    ]) {
      const r = decode([{ type: 'thread.started', thread_id: 't' }, { type: 'turn.started' }, { type: 'item.completed', item }, { type: 'turn.completed', usage: {} }]);
      assert.deepEqual(Buffer.from(r.finalMessage, 'utf8'), Buffer.from(TEXT, 'utf8'));
      const ev = r.events.find((e) => e.eventKind === 'agent_message');
      assert.equal(ev.payload.text, TEXT); assert.equal(ev.payload.truncated, false);
    }
  });
  it('frames separated by CRLF still decode (the frame separator is not part of the text)', () => {
    const line = JSON.stringify({ type: 'item.completed', item: { id: 'i', type: 'agent_message', text: 'a\nb' } });
    assert.equal(decode([], { stdoutUtf8: line + '\r\n' }).finalMessage, 'a\nb');
  });
  it('what is NOT an assistant message is never promoted to the final message: user messages, unknown parts, started items, other item kinds', () => {
    const none = (items, type = 'item.completed') => assert.equal(decode(items.map((item) => ({ type, item }))).finalMessage, null, JSON.stringify(items).slice(0, 80));
    none([{ id: 'i', type: 'message', role: 'user', content: [{ type: 'text', text: 'x' }] }]);
    none([{ id: 'i', type: 'message', role: 'assistant', content: [{ type: 'text', text: 'x' }, { type: 'image', url: 'u' }] }], 'item.completed'); // a part not understood: not guessed
    none([{ id: 'i', type: 'message', role: 'assistant', content: [] }]);
    none([{ id: 'i', type: 'reasoning', text: 'secret thoughts' }]);
    none([{ id: 'i', type: 'agent_message', text: 'partial' }], 'item.started');
    none([{ id: 'i', type: 'agent_message', text: 42 }]);
  });
  it('the LAST completed assistant message is the final one; an over-long one is flagged truncated (the return policy then refuses it) and never presented as complete', () => {
    const r = decode([{ type: 'item.completed', item: { id: '1', type: 'agent_message', text: 'first' } }, { type: 'item.completed', item: { id: '2', type: 'agent_message', text: 'x'.repeat(9000) } }]);
    assert.equal(r.finalMessage.length, 8192);
    assert.equal(r.events.filter((e) => e.eventKind === 'agent_message').at(-1).payload.truncated, true);
    const ok = decode([{ type: 'item.completed', item: { id: '2', type: 'agent_message', text: 'y'.repeat(8192) } }]);
    assert.equal(ok.events.find((e) => e.eventKind === 'agent_message').payload.truncated, false, 'exactly the limit is complete');
  });
  it('non-JSON and unknown frames are kept only as bounded data; they never become the final message', () => {
    const r = decode(['not json at all', { type: 'some.future.frame', item: { type: 'agent_message', text: 'ignored' } }, { type: 'error', message: 'boom' }]);
    assert.equal(r.finalMessage, null); assert.equal(r.unparsedLines, 1);
  });
});

describe('SW-067 failure diagnostics survive a failed run (bounded, masked, never a result)', () => {
  const inv = { runId: 'run.' + 'b'.repeat(32), projectId: 'project.sw067', pluginId: 'plugin.sw067', operationId: 'op.sw067' };
  const parse = (frames, over = {}) => parseCodexExecJsonl(inv, { outcome: 'EXITED', exitCode: 1, stdoutUtf8: frames.map((f) => JSON.stringify(f)).join('\n') + '\n', stderrUtf8: '', ...over }, () => 1_700_000_000_000);
  it('error / turn.failed / error-item messages are kept as a short detail; secrets are masked; the final message stays null', () => {
    const secret = 'A'.repeat(45);
    const r = parse([
      { type: 'thread.started', thread_id: 't' }, { type: 'turn.started' },
      { type: 'error', message: 'Reconnecting... 3/5 (stream disconnected) Bearer abc.DEF-123 ' + secret },
      { type: 'item.completed', item: { id: 'i', type: 'error', message: 'boom\nline2' } },
      { type: 'turn.failed', error: { message: 'word '.repeat(100) } },
    ]);
    const details = r.events.filter((e) => e.eventKind === 'stdout_chunk').map((e) => e.payload.detail);
    assert.match(details[0], /^Reconnecting\.\.\. 3\/5 \(stream disconnected\) Bearer \[MASKED\] \[MASKED\]$/);
    assert.equal(details[1], 'boom line2'); assert.equal(details[2].length, 300);
    assert.equal(r.finalMessage, null);
    assert.equal(JSON.stringify(r.events).includes(secret), false);
  });
  it('a failed run keeps a masked stderr tail on its terminal event; a successful one keeps none', () => {
    const bad = parse([{ type: 'turn.started' }], { stderrUtf8: 'ERROR: request failed\nAuthorization: Bearer tok.en-1234 ' + 'Z'.repeat(60) });
    const term = bad.events.at(-1);
    assert.equal(term.eventKind, 'run_failed'); assert.equal(term.payload.stderrTail, 'ERROR: request failed Authorization: Bearer [MASKED] [MASKED]');
    const ok = parse([{ type: 'turn.started' }], { exitCode: 0, stderrUtf8: 'warning only' });
    assert.equal(ok.events.at(-1).eventKind, 'run_completed'); assert.equal('stderrTail' in ok.events.at(-1).payload, false);
  });
});
