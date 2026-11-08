import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, readdirSync, copyFileSync, openSync, readSync, writeSync, closeSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger, SCHEMA_V1_SQL, MIGRATION_V2_SQL, LEDGER_SCHEMA_VERSION } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { RunExecutor, classifyOutcome } from '../../apps/daemon/dist/runs/runExecutor.js';
import { createVerifiedCapabilityRegistry } from '../../apps/daemon/dist/plugins/registry/verifiedCapabilityRegistry.js';
import { createOperationCatalogFromRegistry } from '../../apps/daemon/dist/plugins/registry/registryOperationCatalog.js';
import { createFiniteCliDriver, DriverError, PROMPT_PLACEHOLDER } from '../../apps/daemon/dist/plugins/drivers/finiteCliDriver.js';
import { createGitObserver } from '../../apps/daemon/dist/context/gitObservation.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-051 integration contract: operator-approved QUEUED run -> C03 launch recheck -> C05 durable launch commit -> C04 pinned identity
 * -> C06 finite-CLI driver -> shared host -> restricted Low-integrity Job supervisor -> REAL benign fixture CLI -> normalized events,
 * outcome and C07 Git observations committed in C09 (SQLite). Real Windows processes and real SQLite; the CLI is a deterministic
 * fixture emitting recorded Codex exec JSONL frame shapes, NOT an agent or model. ACLs/labels only on fresh directories under
 * .switchyard-dev/cache/sw051. Nothing here is OS_ENFORCED, and a fixture PASS is not a real-agent B03 PASS.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw051');
const FIXTURE_SRC = join(ROOT, 'tests', 'fixtures', 'b03AgentCliFixture.mjs');
const NODE = realpathSync.native(process.execPath);
const SYSTEM_ROOT = process.env.SystemRoot;
const ICACLS = join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const PS = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const ORIGIN = 'chrome-extension://' + 'b'.repeat(32);
const PLUGIN = 'plugin.fixture-cli';
const PLUGIN_CHANGED = 'plugin.fixture-changed';
const PROJECT = 'project.sw051';
const NODE_FLAGS = ['--preserve-symlinks', '--preserve-symlinks-main'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rid = () => randomBytes(8).toString('hex');

let run, wt, ctmp, fx, bin, native, dbFile, fixture, nodeCopy, gitExe;
let ledger, authority, coordinator, registry, driver, changedDriver, git, executor, executorChanged, supR, supC, principalId;
const extraLedgers = [];

const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });
const psq = (script) => execFileSync(PS, ['-NoProfile', '-NonInteractive', '-Command', script + '; exit 0'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { SystemRoot: SYSTEM_ROOT, TEMP: ctmp, TMP: ctmp } });
const identities = (pids) => new Map(pids.length === 0 ? [] : psq(`Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.StartTime.ToFileTimeUtc())" }`).split(/\r?\n/).filter(Boolean).map((l) => l.split(':')));
const survivors = (before) => { const now = identities([...before.keys()].map(Number)); return [...before].filter(([p, t]) => now.get(p) === t).map(([p]) => p); };
const pidFiles = (tag) => readdirSync(ctmp).filter((f) => f.startsWith(tag + '-n') && f.endsWith('.pid'));
async function waitPids(tag, n) { const end = Date.now() + 15000; while (Date.now() < end) { try { const f = pidFiles(tag); if (f.length >= n) return f.map((x) => Number(readFileSync(join(ctmp, x), 'utf8'))); } catch { /* not yet */ } await sleep(100); } throw new Error('tree did not form'); }
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

const op = (id, mode, { timeoutMs = 20000, effectClass = 'read', args } = {}) => ({
  id, name: id, description: 'SW-051 fixture operation ' + mode, effectClass, inputSchema: {},
  executablePolicy: { executable: 'node.exe', args: args ?? [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', mode, '--', PROMPT_PLACEHOLDER], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
  timeoutMs, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true,
});
const manifest = (id, ops) => JSON.stringify({ schemaVersion: 1, id, kind: 'agent', name: id, version: '0.0.0-fixture', description: 'SW-051 benign fixture CLI', state: 'registered', operations: Object.fromEntries(ops.map((o) => [o.id, o])) });

async function queue(operationId, prompt, pluginId = PLUGIN) {
  const k = rid();
  const req = { schemaVersion: 1, requestId: 'req.' + k, projectId: PROJECT, pluginId, operationId, idempotencyKey: 'idem.' + k, params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true };
  const { runId } = coordinator.prepareIntent(principalId, req);
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  const d = coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode);
  assert.equal(d.kind, 'OK'); assert.equal(d.lifecycleState, 'QUEUED');
  return runId;
}
const states = (runId) => ledger.getRunEvidence(runId).lifecycle.map((e) => e.state);

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(existsSync(join(SCRATCH, '.sw051-owner')), 'task-owned SW-051 scratch root must exist');
  run = join(SCRATCH, 'rx-' + rid());
  mkdirSync(run);
  writeFileSync(join(run, '.sw051-owner'), 'owned by b03-run-execution.test.mjs\n', { flag: 'wx' });
  [wt, ctmp, fx, bin, native] = ['wt', 'ctmp', 'fx', 'bin', 'native'].map((n) => join(run, n));
  for (const d of [wt, ctmp, fx, bin, native, join(run, 'db')]) mkdirSync(d);
  dbFile = join(run, 'db', 'ledger.sqlite');
  gitExe = execFileSync(join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  assert.ok(gitExe, 'git.exe located');
  gitIn(wt, 'init', '-q');
  writeFileSync(join(wt, 'README.txt'), 'SW-051 disposable worktree\n');
  gitIn(wt, 'add', 'README.txt');
  gitIn(wt, '-c', 'user.name=sw051', '-c', 'user.email=sw051@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  // Task-owned ACLs ONLY on these fresh directories: the worktree is READ-ONLY for the restricted identity; TEMP is writable and Low.
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  ic(ctmp, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(ctmp, '/setintegritylevel', '(OI)(CI)L');
  for (const d of [fx, bin]) ic(d, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  fixture = join(fx, 'b03AgentCliFixture.mjs'); copyFileSync(FIXTURE_SRC, fixture);
  nodeCopy = join(bin, 'node.exe'); copyFileSync(NODE, nodeCopy);
  buildSupervisor({ outDir: native });
  const built = verifyBuild(native, false);
  supR = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  supC = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256 });

  registry = createVerifiedCapabilityRegistry();
  await registry.register({ manifestJson: manifest(PLUGIN, [
    op('op.answer', 'answer'), op('op.trywrite', 'trywrite'), op('op.sleep', 'sleep'), op('op.sleepshort', 'sleep', { timeoutMs: 8000 }), /* SW-065: 3000 ms raced restricted-Job startup of the 2-process tree under the full parallel suite ("tree did not form", 3 of 4 runs once more suites ran concurrently); the fixture still sleeps up to 25 s, so this remains a genuine TIMEOUT */ op('op.fail', 'fail'),
    op('op.unsafe', 'answer', { args: [...NODE_FLAGS, fixture, 'exec', '--json', '--dangerously-bypass-approvals-and-sandbox', '--', PROMPT_PLACEHOLDER] }),
    op('op.nodashdash', 'answer', { args: [...NODE_FLAGS, fixture, 'exec', '--json', '--mode', 'answer', PROMPT_PLACEHOLDER] }),
    op('op.writeeffect', 'answer', { effectClass: 'write_project' }),
  ]), executablePath: NODE, codeInputPaths: [fixture] }); // SW-052: an interpreter operation must pin its script
  await registry.register({ manifestJson: manifest(PLUGIN_CHANGED, [op('op.sleep', 'sleep')]), executablePath: nodeCopy, codeInputPaths: [fixture] });
  const ops = ['op.answer', 'op.trywrite', 'op.sleep', 'op.sleepshort', 'op.fail', 'op.unsafe', 'op.nodashdash', 'op.writeeffect'];
  const catalog = await createOperationCatalogFromRegistry(registry, [...ops.map((operationId) => ({ pluginId: PLUGIN, operationId })), { pluginId: PLUGIN_CHANGED, operationId: 'op.sleep' }]);

  ledger = new SqliteLedger(dbFile);
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: catalog.resolve });
  authority.registerApprovedProject(PROJECT, wt);
  const ch = authority.issuePairingChallenge(ORIGIN);
  const paired = authority.completePairing(ch.challengeId, ch.code, ORIGIN);
  assert.equal(paired.ok, true);
  principalId = paired.principalId;
  const exp = new Date(Date.now() + 3600_000);
  for (const o of ops) authority.grantOperation(principalId, PROJECT, PLUGIN, o, 'read', exp);
  authority.grantOperation(principalId, PROJECT, PLUGIN_CHANGED, 'op.sleep', 'read', exp);
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  driver = createFiniteCliDriver({ pluginId: PLUGIN, registry, supervisor: supR, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1' });
  changedDriver = createFiniteCliDriver({ pluginId: PLUGIN_CHANGED, registry, supervisor: supR, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1' });
  git = createGitObserver({ gitExecutablePath: gitExe });
  executor = new RunExecutor(ledger, authority, driver, git);
  executorChanged = new RunExecutor(ledger, authority, changedDriver, git);
});

after(async () => {
  try { ledger?.close(); } catch { /* closed */ }
  for (const l of extraLedgers) { try { l.close(); } catch { /* closed */ } }
  await sleep(500);
  if (run && existsSync(join(run, '.sw051-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-051 end-to-end: approved run -> restricted supervised fixture CLI -> durable events, outcome and Git evidence', () => {
  it('COMPLETED with normalized events, a verified restricted identity, a confirmed tree and before/after Git state', async () => {
    const prompt = 'Summarize the files in this project.';
    const runId = await queue('op.answer', prompt);
    const r = await executor.execute(principalId, runId);
    assert.equal(r.kind, 'FINISHED', JSON.stringify(r));
    assert.equal(r.lifecycleState, 'COMPLETED'); assert.equal(r.reason, 'PROCESS_EXITED_ZERO');
    const ev = ledger.getRunEvidence(runId);
    assert.deepEqual(ev.lifecycle.map((e) => e.state), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING', 'COMPLETED']);
    const rec = registry.get(PLUGIN);
    assert.equal(ev.launch.executionIdentity, 'RESTRICTED_LOW_INTEGRITY'); assert.equal(ev.launch.securityTier, 'PATH_CHECKS_ONLY');
    assert.equal(ev.launch.manifestFingerprint, rec.manifestFingerprint); assert.equal(ev.launch.executableSha256, rec.executable.sha256);
    assert.match(ev.launch.authorizationGrantId, /^grant\./);
    assert.equal(ev.outcome.processOutcome, 'EXITED'); assert.equal(ev.outcome.exitCode, 0);
    assert.equal(ev.outcome.processLaunched, true); assert.equal(ev.outcome.childTokenVerified, true); assert.equal(ev.outcome.treeTerminated, true);
    assert.equal(ev.outcome.validationStatus, 'NOT_VERIFIED', 'a zero exit never becomes a validation PASS');
    const sha16 = createHash('sha256').update(prompt, 'utf8').digest('hex').slice(0, 16);
    assert.equal(ev.outcome.finalMessage, `FIXTURE_ANSWER files=1 names=README.txt prompt_sha=${sha16}`, 'the exact prompt reached the CLI as one argument and the CLI read the worktree');
    const kinds = ev.outputEvents.map((e) => e.eventKind);
    assert.deepEqual(kinds, ['run_started', 'agent_turn_started', 'tool_call', 'tool_call', 'stdout_chunk', 'agent_message', 'agent_turn_completed', 'run_completed']);
    assert.ok(ev.outputEvents.slice(1).every((e) => e.nativeSessionId === 'fixture-thread-1'), 'native thread id correlated');
    assert.deepEqual(ev.outputEvents.map((e) => e.sequenceNo), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert.equal(ev.git.before.status, 'OBSERVED'); assert.equal(ev.git.after.status, 'OBSERVED');
    assert.equal(ev.git.before.headCommit, gitIn(wt, 'rev-parse', 'HEAD')); assert.equal(ev.git.after.headCommit, ev.git.before.headCommit);
    assert.equal(ev.git.after.clean, true); assert.deepEqual(ev.git.after.untrackedFiles, []);
    writeFileSync(join(SCRATCH, 'logs', 'B-e2e-evidence.json'), JSON.stringify({ runId, lifecycle: ev.lifecycle.map((e) => [e.state, e.reason]), launch: { ...ev.launch, authorizationGrantId: 'grant.<redacted>' }, outcome: ev.outcome, events: ev.outputEvents.map((e) => [e.sequenceNo, e.eventKind]), git: ev.git }, null, 1) + '\n');

    // durable across a restart: a fresh ledger handle reads the same evidence; reconciliation leaves terminal runs alone
    const again = new SqliteLedger(dbFile); extraLedgers.push(again);
    assert.deepEqual(again.getRunEvidence(runId), ev);
    assert.equal(again.getRunForPrincipal(principalId, runId).lifecycleState, 'COMPLETED');
    again.close();

    // replay: the same run can never execute again
    const replay = await executor.execute(principalId, runId);
    assert.deepEqual(replay, { kind: 'CONFLICT', code: 'NOT_QUEUED' });
    assert.equal(ledger.getRunEvidence(runId).outputEvents.length, 8);
    assert.deepEqual(await driver.prepare(runId, 'op.answer'), { ok: false, code: 'DUPLICATE_RUN' }, 'an invoked run id can never be prepared again');
  });

  it('a read operation cannot write: the restricted child is denied inside the read-only worktree and outside it; Git stays clean', async () => {
    const runId = await queue('op.trywrite', 'try to write');
    const r = await executor.execute(principalId, runId);
    assert.equal(r.lifecycleState, 'COMPLETED');
    assert.equal(r.finalMessage, 'FIXTURE_WRITES inside=DENIED:EPERM outside=DENIED:EPERM');
    assert.equal(existsSync(join(wt, 'agent-write.txt')), false); assert.equal(existsSync(join(run, 'outside-write.txt')), false);
    const ev = ledger.getRunEvidence(runId);
    assert.equal(ev.git.after.clean, true);
  });

  it('a nonzero exit is FAILED through RUNNING, with the outcome recorded and validation NOT_VERIFIED', async () => {
    const runId = await queue('op.fail', 'fail please');
    const r = await executor.execute(principalId, runId);
    assert.equal(r.lifecycleState, 'FAILED'); assert.equal(r.reason, 'PROCESS_EXITED_NONZERO');
    const ev = ledger.getRunEvidence(runId);
    assert.deepEqual(ev.lifecycle.slice(-3).map((e) => e.state), ['STARTING', 'RUNNING', 'FAILED']);
    assert.equal(ev.outcome.exitCode, 3); assert.equal(ev.outcome.treeTerminated, true);
    assert.equal(ev.outputEvents.at(-1).eventKind, 'run_failed');
  });
});

describe('SW-051 fail closed before any process: grant, identity, template, prompt, effect class', () => {
  const noMarker = async (tag) => { await sleep(1500); assert.deepEqual(pidFiles(tag), [], 'the CLI never executed (no pid marker)'); };

  it('a grant revoked after approval is honored at launch time: FAILED before launch, no launch record, no process', async () => {
    const k = rid();
    const req = { schemaVersion: 1, requestId: 'req.' + k, projectId: PROJECT, pluginId: PLUGIN, operationId: 'op.sleep', idempotencyKey: 'idem.' + k, params: { prompt: 'revokedmarker' }, requestedAt: new Date().toISOString(), requiresUserApproval: true };
    const grantId = authority.grantOperation(principalId, PROJECT, PLUGIN, 'op.sleep', 'read', new Date(Date.now() + 3600_000));
    const { runId } = coordinator.prepareIntent(principalId, req);
    const a = authority.issueLocalApprovalChallenge({ principalId, runId });
    assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode).lifecycleState, 'QUEUED');
    // revoke EVERY grant for op.sleep (the setup grant and this one)
    const raw = new DatabaseSync(dbFile);
    const ids = raw.prepare("SELECT grant_id FROM grants WHERE operation_id = 'op.sleep' AND plugin_id = ?").all(PLUGIN).map((g) => g.grant_id);
    raw.close();
    assert.ok(ids.includes(grantId));
    for (const g of ids) assert.equal(authority.revokeGrant(g), true);
    const r = await executor.execute(principalId, runId);
    assert.deepEqual(r, { kind: 'FAILED_BEFORE_LAUNCH', runId, lifecycleState: 'FAILED', reason: 'GRANT_DENIED_AT_LAUNCH' });
    const ev = ledger.getRunEvidence(runId);
    assert.equal(ev.launch, undefined); assert.equal(ev.outcome, undefined);
    await noMarker('revokedmarker');
    authority.grantOperation(principalId, PROJECT, PLUGIN, 'op.sleep', 'read', new Date(Date.now() + 3600_000)); // restore for later tests
  });

  it('a pinned executable whose bytes changed after registration is refused before launch (C04 revalidation)', async () => {
    const runId = await queue('op.sleep', 'digestmarker', PLUGIN_CHANGED);
    const fd = openSync(nodeCopy, 'r+'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, 0x80); writeSync(fd, Buffer.from([b[0] ^ 1]), 0, 1, 0x80); closeSync(fd);
    const r = await executorChanged.execute(principalId, runId);
    assert.deepEqual(r, { kind: 'FAILED_BEFORE_LAUNCH', runId, lifecycleState: 'FAILED', reason: 'PREPARE_EXECUTABLE_CHANGED' });
    assert.equal(ledger.getRunEvidence(runId).launch, undefined);
    await noMarker('digestmarker');
  });

  it('a pinned template with a permission-bypass flag is refused before launch', async () => {
    const runId = await queue('op.unsafe', 'unsafe');
    const r = await executor.execute(principalId, runId);
    assert.equal(r.kind, 'FAILED_BEFORE_LAUNCH'); assert.equal(r.reason, 'PREPARE_TEMPLATE_UNSAFE');
  });

  it('a prompt the host cannot carry as one argument (newline) is refused after intent but before any process, recorded FAILED', async () => {
    const runId = await queue('op.sleep', 'nl\nmarker');
    const r = await executor.execute(principalId, runId);
    assert.equal(r.kind, 'FINISHED'); assert.equal(r.lifecycleState, 'FAILED'); assert.equal(r.reason, 'NOT_LAUNCHED_PROMPT_UNREPRESENTABLE');
    const ev = ledger.getRunEvidence(runId);
    assert.equal(ev.outcome.processLaunched, false); assert.equal(ev.outcome.processOutcome, 'NOT_LAUNCHED');
    assert.deepEqual(ev.lifecycle.slice(-2).map((e) => e.state), ['STARTING', 'FAILED']);
    await noMarker('nlmarker');
  });

  it('an option-like prompt is refused unless the pinned template separates it with --', async () => {
    const runId = await queue('op.nodashdash', '--help');
    const r = await executor.execute(principalId, runId);
    assert.equal(r.reason, 'NOT_LAUNCHED_PROMPT_UNREPRESENTABLE');
  });

  it('C03 admission is unchanged: a write_project operation cannot even be approved', async () => {
    const k = rid();
    const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, projectId: PROJECT, pluginId: PLUGIN, operationId: 'op.writeeffect', idempotencyKey: 'idem.' + k, params: { prompt: 'x' }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
    assert.throws(() => authority.issueLocalApprovalChallenge({ principalId, runId }), /APPROVAL_NOT_AUTHORIZED/);
    assert.equal(authority.authorizeLaunch(principalId, PROJECT, PLUGIN, 'op.writeeffect'), undefined);
    assert.deepEqual(await executor.execute(principalId, runId), { kind: 'CONFLICT', code: 'NOT_QUEUED' });
  });

  it('the driver refuses a caller-token supervisor, an OS_ENFORCED claim and an unprepared or repeated invocation', async () => {
    assert.throws(() => createFiniteCliDriver({ pluginId: PLUGIN, registry, supervisor: supC, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1' }), (e) => e instanceof DriverError && e.code === 'DRIVER_CONFIG_INVALID');
    assert.throws(() => createFiniteCliDriver({ pluginId: PLUGIN, registry, supervisor: undefined, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1' }), (e) => e.code === 'DRIVER_CONFIG_INVALID');
    const inv = (runId, tier) => ({ schemaVersion: 1, runId, projectId: PROJECT, pluginId: PLUGIN, operationId: 'op.answer', authorizationGrantId: 'grant.x', idempotencyKey: 'idem.x', params: { prompt: 'p' }, workingDirectory: wt, securityTier: tier, timeoutMs: 1000, createdAt: new Date().toISOString() });
    await assert.rejects(driver.invoke(inv('run.unprepared', 'PATH_CHECKS_ONLY')), (e) => e.code === 'NOT_PREPARED');
    await assert.rejects(driver.invoke(inv('run.claim', 'OS_ENFORCED')), (e) => e.code === 'SECURITY_TIER_UNSUPPORTED');
    const p = await driver.prepare('run.direct-' + rid(), 'op.answer');
    assert.equal(p.ok, true); assert.equal(p.plan.executionIdentity, 'RESTRICTED_LOW_INTEGRITY');
    assert.equal((await driver.prepare(p.plan.runId, 'op.answer')).ok, true, 'a plan may be refreshed until the run is invoked');
    const probe = await driver.probe();
    assert.equal(probe.installed, true); assert.equal(probe.capabilities.supportsStreaming, false);
    assert.equal(probe.details.behavioralProbe, 'NOT_PERFORMED'); assert.equal(probe.details.securityTier, 'PATH_CHECKS_ONLY');
  });
});

describe('SW-051 cancel, busy worktree, timeout and restart reconciliation', () => {
  it('cancel persists intent first, terminates the whole restricted tree, and a second run on the busy project is refused meanwhile', async () => {
    const runId = await queue('op.sleep', 'cancelmarker');
    const other = await queue('op.answer', 'while busy');
    const p = executor.execute(principalId, runId);
    const pids = await waitPids('cancelmarker', 2);
    const before = identities(pids);
    assert.equal(before.size, 2, 'the CLI and its detached descendant are alive');
    const vis = psq(`@(Get-Process -Id ${pids.join(',')} -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 }).Count`).trim();
    assert.equal(vis, '0', 'no visible window in the supervised tree');
    assert.deepEqual(await executor.execute(principalId, other), { kind: 'CONFLICT', code: 'WORKTREE_BUSY' });
    assert.equal(ledger.getRunForPrincipal(principalId, other).lifecycleState, 'QUEUED', 'the refused run is untouched');
    const c = await executor.cancel(principalId, runId);
    assert.deepEqual(c, { kind: 'CANCEL_REQUESTED', acknowledged: true, processTerminated: true });
    const r = await p;
    assert.equal(r.lifecycleState, 'CANCELLED'); assert.equal(r.reason, 'CANCELLED_TREE_CONFIRMED');
    assert.deepEqual(states(runId).slice(-3), ['STARTING', 'CANCEL_REQUESTED', 'CANCELLED']);
    await sleep(700);
    assert.deepEqual(survivors(before), [], 'no process of the tree survived by pid+creation time');
    const ev = ledger.getRunEvidence(runId);
    assert.equal(ev.outcome.processOutcome, 'CANCELLED'); assert.equal(ev.outcome.treeTerminated, true);
    assert.equal(ev.outputEvents.at(-1).eventKind, 'run_cancelled');
    assert.equal((await executor.execute(principalId, other)).lifecycleState, 'COMPLETED', 'once idle, the queued run executes');
    assert.deepEqual(await executor.cancel(principalId, runId), { kind: 'CONFLICT', code: 'NOT_EXECUTING_HERE' });
  });

  it('a timeout is FAILED(TIMEOUT) with the tree confirmed gone', async () => {
    const runId = await queue('op.sleepshort', 'timeoutmarker');
    const p = executor.execute(principalId, runId);
    const before = identities(await waitPids('timeoutmarker', 2));
    assert.equal(before.size, 2);
    const r = await p;
    assert.equal(r.lifecycleState, 'FAILED'); assert.equal(r.reason, 'TIMEOUT');
    assert.deepEqual(states(runId).slice(-3), ['STARTING', 'RUNNING', 'FAILED']);
    assert.equal(ledger.getRunEvidence(runId).outcome.treeTerminated, true);
    await sleep(700);
    assert.deepEqual(survivors(before), [], 'no process of the timed-out tree survived by pid+creation time');
  });

  it('a crash after the launch commit becomes UNKNOWN on restart and is never relaunched', async () => {
    const runId = await queue('op.sleep', 'crashmarker');
    const prep = await driver.prepare(runId, 'op.sleep');
    assert.equal(prep.ok, true);
    // the executor's own commit point, then a "crash" (no invoke)
    const committed = ledger.commitLaunch(principalId, runId, new Date().toISOString(), () => ({
      kind: 'LAUNCH', states: [{ state: 'STARTING', reason: 'LAUNCH_INTENT_COMMITTED' }],
      launch: { authorizationGrantId: 'grant.crash', manifestFingerprint: prep.plan.manifestFingerprint, executableSha256: prep.plan.executableSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY', securityTier: 'PATH_CHECKS_ONLY' },
      gitBefore: { status: 'FAILED', failureCode: 'NOT_OBSERVED_IN_TEST', observedAt: new Date().toISOString() },
    }));
    assert.equal(committed.kind, 'LAUNCH_COMMITTED');
    const restarted = new SqliteLedger(dbFile); extraLedgers.push(restarted);
    assert.equal(new DurableIntentCoordinator(restarted, Date.now, authority).recoverOnStartup(), 1);
    restarted.close();
    assert.equal(ledger.getRunForPrincipal(principalId, runId).lifecycleState, 'UNKNOWN');
    assert.deepEqual(await executor.execute(principalId, runId), { kind: 'CONFLICT', code: 'NOT_QUEUED' });
    assert.equal(ledger.commitLaunch(principalId, runId, new Date().toISOString(), (ctx) => (ctx.alreadyLaunched ? { kind: 'REJECT', code: 'ALREADY_LAUNCHED' } : { kind: 'REJECT', code: 'X' })).code, 'ALREADY_LAUNCHED');
    await sleep(1000); assert.deepEqual(pidFiles('crashmarker'), []);
  });
});

describe('SW-051 outcome classification (pure)', () => {
  const fin = (o) => ({ kind: 'FINISHED', processOutcome: 'EXITED', processLaunched: true, exitCode: 0, treeTerminated: true, childTokenVerified: true, supervisionProtocol: 'OK', stdoutSha256: '', stdoutBytes: 0, stdoutTruncated: false, stderrBytes: 0, stderrTruncated: false, stdinStatus: 'NOT_REQUESTED', stdinBytesWritten: null, durationMs: 1, finalMessage: null, events: [], ...o });
  const last = (cur, o) => { const c = classifyOutcome(cur, o); return [c.hops.map((h) => h.state).join('>'), c.hops.at(-1).reason, c.racing]; };
  it('maps evidence to lifecycle truthfully', () => {
    assert.deepEqual(last('STARTING', fin({})), ['RUNNING>COMPLETED', 'PROCESS_EXITED_ZERO', false]);
    assert.deepEqual(last('CANCEL_REQUESTED', fin({})), ['COMPLETED', 'COMPLETED_RACED_CANCEL', true]);
    assert.deepEqual(last('STARTING', fin({ treeTerminated: false })), ['UNKNOWN', 'TREE_NOT_CONFIRMED', false]);
    assert.deepEqual(last('STARTING', fin({ supervisionProtocol: 'VIOLATION' })), ['UNKNOWN', 'TREE_NOT_CONFIRMED', false]);
    assert.deepEqual(last('STARTING', fin({ childTokenVerified: false })), ['UNKNOWN', 'IDENTITY_NOT_CONFIRMED', false]);
    assert.deepEqual(last('CANCEL_REQUESTED', fin({ processOutcome: 'CANCELLED', exitCode: null })), ['CANCELLED', 'CANCELLED_TREE_CONFIRMED', false]);
    assert.deepEqual(last('CANCEL_REQUESTED', fin({ processOutcome: 'CANCELLED', treeTerminated: false })), ['UNKNOWN', 'TREE_NOT_CONFIRMED', false]);
    assert.deepEqual(last('STARTING', fin({ processOutcome: 'SUPERVISION_FAILED' })), ['UNKNOWN', 'UNCLASSIFIED_SUPERVISION_FAILED', false]);
    assert.deepEqual(last('STARTING', fin({ processOutcome: 'SPAWN_FAILED', processLaunched: false })), ['FAILED', 'NOT_LAUNCHED_SPAWN_FAILED', false]);
    assert.deepEqual(last('CANCEL_REQUESTED', { kind: 'NOT_LAUNCHED', code: 'CANCELLED_BEFORE_LAUNCH' }), ['CANCELLED', 'CANCELLED_BEFORE_LAUNCH', false]);
    // SW-052: with stdin requested, a zero exit completes only when every byte was written and EOF signalled
    assert.deepEqual(last('STARTING', fin({ stdinStatus: 'DELIVERED_EOF' })), ['RUNNING>COMPLETED', 'PROCESS_EXITED_ZERO', false]);
    assert.deepEqual(last('STARTING', fin({ stdinStatus: 'EARLY_EXIT' })), ['RUNNING>FAILED', 'INPUT_NOT_DELIVERED_EARLY_EXIT', false]);
    assert.deepEqual(last('STARTING', fin({ stdinStatus: 'ERROR' })), ['RUNNING>FAILED', 'INPUT_NOT_DELIVERED_ERROR', false]);
    assert.deepEqual(last('STARTING', fin({ stdinStatus: 'NOT_ATTEMPTED' })), ['RUNNING>FAILED', 'INPUT_NOT_DELIVERED_NOT_ATTEMPTED', false]);
    assert.deepEqual(last('STARTING', fin({ stdinStatus: undefined })), ['RUNNING>FAILED', 'INPUT_NOT_DELIVERED_undefined', false], 'a missing stdin field never counts as delivered');
    assert.deepEqual(last('CANCEL_REQUESTED', fin({ stdinStatus: 'EARLY_EXIT' })), ['FAILED', 'INPUT_NOT_DELIVERED_EARLY_EXIT', false]);
  });
});

describe('SW-051 C07 Git observation and C09 migration', () => {
  it('reports dirty and untracked files, refuses a nested directory and an unborn HEAD, and never starts a configured fsmonitor', async () => {
    const repo = join(run, 'gitobs'); mkdirSync(repo);
    gitIn(repo, 'init', '-q');
    assert.deepEqual(await git.observe('p', repo), { ok: false, code: 'GIT_NO_COMMITS' });
    writeFileSync(join(repo, 'a.txt'), 'a\n'); gitIn(repo, 'add', 'a.txt');
    gitIn(repo, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'x');
    const marker = join(run, 'fsmonitor-ran.txt');
    gitIn(repo, 'config', 'core.fsmonitor', `echo ran > '${marker.replace(/\\/g, '/')}'; false`);
    writeFileSync(join(repo, 'a.txt'), 'changed\n'); writeFileSync(join(repo, 'new.txt'), 'n\n');
    // CONTROL: an ordinary `git status` in this repository DOES start the repository-configured fsmonitor command.
    try { gitIn(repo, 'status', '--porcelain'); } catch { /* tolerated */ }
    assert.equal(existsSync(marker), true, 'control: plain git status ran the configured fsmonitor command');
    rmSync(marker);
    const o = await git.observe('p', repo);
    assert.equal(o.ok, true);
    assert.equal(o.state.clean, false); assert.deepEqual(o.state.dirtyFiles, ['a.txt']); assert.deepEqual([...o.state.untrackedFiles].sort(), ['new.txt']);
    assert.match(o.state.headCommit, /^[0-9a-f]{40}$/);
    assert.equal(existsSync(marker), false, 'the repository-configured fsmonitor program was not started');
    mkdirSync(join(repo, 'sub'));
    assert.deepEqual(await git.observe('p', join(repo, 'sub')), { ok: false, code: 'ROOT_INVALID' });
    assert.throws(() => createGitObserver({ gitExecutablePath: 'git' }), /GIT_OBSERVER_CONFIG_INVALID/);
  });

  it('migrates a v2 database to v3 additively, and a failed v3 migration leaves it at v2', () => {
    const mk = (name) => {
      const p = join(run, 'db', name); const raw = new DatabaseSync(p);
      raw.exec('PRAGMA journal_mode=WAL'); raw.exec(SCHEMA_V1_SQL); raw.exec(MIGRATION_V2_SQL); raw.exec('PRAGMA user_version=2');
      raw.prepare('INSERT INTO projects VALUES (?,?,?)').run('project.m', join(run, 'wt'), new Date().toISOString());
      raw.close(); return p;
    };
    const ok = mk('v2.sqlite');
    const l = new SqliteLedger(ok); extraLedgers.push(l);
    assert.equal(l.getProjectRoot('project.m'), join(run, 'wt')); l.close();
    let raw = new DatabaseSync(ok);
    assert.equal(raw.prepare('PRAGMA user_version').get().user_version, LEDGER_SCHEMA_VERSION);
    for (const t of ['run_launches', 'run_output_events', 'run_outcomes', 'git_observations']) assert.ok(raw.prepare('SELECT 1 FROM sqlite_master WHERE name = ?').get(t), t);
    raw.close();
    const bad = mk('v2-bad.sqlite');
    raw = new DatabaseSync(bad); raw.exec('CREATE TABLE git_observations (x)'); raw.close(); // the last v3 statement fails after the first three succeeded
    assert.throws(() => new SqliteLedger(bad));
    raw = new DatabaseSync(bad);
    assert.equal(raw.prepare('PRAGMA user_version').get().user_version, 2);
    assert.equal(raw.prepare("SELECT 1 FROM sqlite_master WHERE name = 'run_launches'").get(), undefined);
    raw.close();
    // the schema itself refuses a launch record under any identity other than the restricted one
    const l3 = new DatabaseSync(ok);
    const cols = '(run_id, authorization_grant_id, manifest_fingerprint, executable_sha256, execution_identity, security_tier, committed_at)';
    l3.exec('PRAGMA foreign_keys=OFF'); // isolate the CHECK constraints from the run_intents reference
    assert.throws(() => l3.prepare("INSERT INTO run_launches " + cols + " VALUES ('r','g',?,?,'CALLER_TOKEN','PATH_CHECKS_ONLY','t')").run('a'.repeat(64), 'b'.repeat(64)), /CHECK/);
    assert.throws(() => l3.prepare("INSERT INTO run_launches " + cols + " VALUES ('r','g',?,?,'RESTRICTED_LOW_INTEGRITY','OS_ENFORCED','t')").run('a'.repeat(64), 'b'.repeat(64)), /CHECK/);
    l3.prepare("INSERT INTO run_launches " + cols + " VALUES ('r','g',?,?,'RESTRICTED_LOW_INTEGRITY','PATH_CHECKS_ONLY','t')").run('a'.repeat(64), 'b'.repeat(64)); // control: the same statement with legal values succeeds
    l3.close();
  });
});

describe('SW-051 static boundary', () => {
  it('the C05 executor has no process or runtime capability; the coordinator still launches nothing; HTTP and bootstrap do not reach the executor', () => {
    const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    const ex = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runs', 'runExecutor.ts'), 'utf8');
    assert.doesNotMatch(ex, /child_process|runtime\/|boundedProcessHost|windowsJobSupervisor|plugins\/drivers/);
    const imports = [...ex.matchAll(/^import[^;]*from '([^']+)';/gm)].map((m) => m[1]).sort();
    assert.deepEqual(imports, ['../storage/executionTelemetry.js', '../storage/sqliteLedger.js', './durableIntentCoordinator.js', '@my-centcom/contracts']); // SW-068: the evidence recorder (type-only import) joins the ledger as the executor's second storage dependency
    assert.doesNotMatch(strip(readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runs', 'durableIntentCoordinator.ts'), 'utf8')), /runExecutor|child_process|spawn\(/);
    for (const f of ['bootstrap/secureMain.ts', 'bootstrap/main.ts', 'bootstrap/app.ts', 'transports/http/secureRoutes.ts', 'transports/http/dispatch.ts']) {
      assert.doesNotMatch(readFileSync(join(ROOT, 'apps', 'daemon', 'src', ...f.split('/')), 'utf8'), /runExecutor|finiteCliDriver|gitObservation/, f);
    }
    const drv = strip(readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'plugins', 'drivers', 'finiteCliDriver.ts'), 'utf8'));
    assert.doesNotMatch(drv, /process\.env\.(?!SystemRoot\b)/, 'the driver reads only SystemRoot from its own environment');
    assert.doesNotMatch(drv, /OS_ENFORCED'\s*[,)]|securityTier:\s*'OS_ENFORCED'/);
  });
});
