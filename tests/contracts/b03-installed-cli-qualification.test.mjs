import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync, readFileSync, copyFileSync, appendFileSync, openSync, writeSync, closeSync } from 'node:fs';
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
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-053 Track A: NON-MODEL qualification of the INSTALLED Codex CLI through the production path
 * C03 (grant, re-checked at launch) -> C04 (pinned executable + fixed argv) -> C05/C09 (durable intent before spawn) ->
 * C06 (restricted Low-integrity Job supervisor) -> C07 (Git before/after). Only `--version` and `--help` are ever executed.
 * No model call, login, prompt submission or credential is involved; the CLI state directories are empty and task-owned.
 * Network behaviour of the CLI is NOT measured here (NOT_VERIFIED). A successful help/version run is NOT an agent-driver pass.
 * Hard cap: SIX installed-CLI invocations in total, counted in a persistent task-owned file before each launch.
 */

const ROOT = realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = join(ROOT, '.switchyard-dev', 'cache', 'sw053');
const SYSTEM_ROOT = process.env.SystemRoot;
const DRIVE = process.env.SystemDrive ?? SYSTEM_ROOT.slice(0, 2);
const ICACLS = join(SYSTEM_ROOT, 'System32', 'icacls.exe');
const CODEX_SRC = join(process.env.APPDATA ?? '', 'npm', 'node_modules', '@openai', 'codex', 'node_modules', '@openai', 'codex-win32-x64', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe');
// SW-067: moved from codex-cli 0.166.0 (9d563ee4...4eb42, SW-022..050) after independent verification: full SHA-256 equal to the file inside the official npm package
// @openai/codex@0.167.0-win32-x64 (registry integrity matched), Authenticode Valid (OpenAI OpCo, LLC), every flag of the reviewed profile present in `exec --help`.
const TRUSTED_CODEX_SHA256 = 'edfdd48f8b458af0906e507b4cb05217b326c3d6e515e9f024e05e3b8d650f70'; // codex-cli 0.167.0
// SW-066: a SECOND build was measured on this machine (npm @openai/codex 0.167.0). It is a CANDIDATE, not a pin: its identity is verified independently of this
// repository (Windows Authenticode signature: Valid, publisher "OpenAI OpCo, LLC", checked below on every run), but making it the pin that real runs require is a
// Global Planner / user decision recorded in the SW-066 report. Until then real runs stay skipped for any build that is not TRUSTED_CODEX_SHA256.
const CANDIDATE_CODEX_BUILDS = Object.freeze({ '9d563ee4e0441ff9d59d612013e0460ddf8e5709735c2d9f6b98b7ef8ca4eb42': 'codex-cli 0.166.0 (previous pin)' });
const CODEX_CAP = 12; // SW-067: up to six more (two revalidation runs of the three non-model cases) NON-model invocations (version, help, replay) to revalidate the new pin; the earlier six stay spent
// The six-invocation budget of SW-053 is fully spent (see .switchyard-dev/cache/sw053/logs/codex-invocations.txt). Real installed-CLI runs are OPT-IN
// (SW053_RUN_INSTALLED_CLI=1) so that the regular suite never spends or exceeds it; every spawn-free refusal below always runs.
const RUN_REAL = process.env.SW053_RUN_INSTALLED_CLI === '1';
const ORIGIN = 'chrome-extension://' + 'd'.repeat(32);
const P = 'plugin.codex-meta';
const PROJECT = 'project.sw053a';
const rid = () => randomBytes(8).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const ic = (...a) => execFileSync(ICACLS, a, { windowsHide: true, shell: false, stdio: 'ignore' });

let run, wt, ctmp, homes, bin, native, codexCopy, gitExe, counter, logFile, installed;
// SW-062: the identity of the installed binary is an ENVIRONMENT fact, measured once. Only REAL runs depend on it being the independently verified build;
// the spawn-free refusal tests pin whatever bytes they measured (they test this code's refusals, not Codex), so a vendor update no longer cancels them.
let measuredSha, identity;
const NEEDS_TRUSTED = () => `INSTALLED_CODEX_CHANGED: installed sha256=${measuredSha} is not the independently verified ${TRUSTED_CODEX_SHA256.slice(0, 16)}... (codex-cli 0.167.0). A real run needs re-verification and Planner approval of a new pin; not run.`;
let ledger, authority, coordinator, registry, principalId, git, supR, driver, executor;

const used = () => (existsSync(counter) ? readFileSync(counter, 'utf8').split('\n').filter(Boolean).length : 0);
const log = (s) => appendFileSync(logFile, s + '\n');
const op = (id, args, extra = {}) => ({
  id, name: id, description: 'SW-053 non-model metadata command', effectClass: 'read', inputSchema: {},
  executablePolicy: { executable: 'codex.exe', args, allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
  timeoutMs: 30000, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true, ...extra,
});
const manifest = (id, ops) => JSON.stringify({ schemaVersion: 1, id, kind: 'agent', name: id, version: '0.167.0-declared', description: 'SW-053 installed CLI metadata operations (no model)', state: 'registered', operations: Object.fromEntries(ops.map((o) => [o.id, o])) });
const gitIn = (cwd, ...a) => execFileSync(gitExe, a, { cwd, windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

async function queue(pluginId, operationId) {
  const k = rid();
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, projectId: PROJECT, pluginId, operationId, idempotencyKey: 'idem.' + k, params: { prompt: 'SW-053 qualification: this text is recorded but never delivered to the metadata command' }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode).lifecycleState, 'QUEUED');
  return runId;
}
function countCodexLaunch(label) {
  assert.ok(used() < CODEX_CAP, 'installed-CLI invocation cap of ' + CODEX_CAP);
  appendFileSync(counter, `${used() + 1} ${label} ${new Date().toISOString()}\n`);
}

before(async () => {
  assert.equal(process.platform, 'win32');
  assert.ok(existsSync(join(SCRATCH, '.sw053-owner')), 'task-owned SW-053 scratch root must exist');
  installed = existsSync(CODEX_SRC);
  run = join(SCRATCH, 'qa-' + rid());
  mkdirSync(run);
  writeFileSync(join(run, '.sw053-owner'), 'owned by b03-installed-cli-qualification.test.mjs\n', { flag: 'wx' });
  mkdirSync(join(SCRATCH, 'logs'), { recursive: true });
  counter = join(SCRATCH, 'logs', 'codex-invocations.txt');
  logFile = join(SCRATCH, 'logs', 'trackA-qualification.log');
  [wt, ctmp, homes, bin, native] = ['wt', 'ctmp', 'homes', 'bin', 'native'].map((n) => join(run, n));
  for (const d of [wt, ctmp, homes, bin, native, join(run, 'db'), join(homes, 'local'), join(homes, 'roaming'), join(homes, 'codex-home')]) mkdirSync(d);
  gitExe = execFileSync(join(SYSTEM_ROOT, 'System32', 'where.exe'), ['git'], { windowsHide: true, encoding: 'utf8' }).split(/\r?\n/).map((s) => s.trim()).find((s) => /\\git\.exe$/i.test(s));
  gitIn(wt, 'init', '-q'); writeFileSync(join(wt, 'README.txt'), 'SW-053 disposable project\n'); gitIn(wt, 'add', 'README.txt');
  gitIn(wt, '-c', 'user.name=sw053', '-c', 'user.email=sw053@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'fixture');
  ic(wt, '/grant', '*S-1-5-12:(OI)(CI)(RX)'); // the project is READ-ONLY for the restricted identity
  for (const d of [ctmp, homes]) { ic(d, '/grant', '*S-1-5-12:(OI)(CI)(M)'); ic(d, '/setintegritylevel', '(OI)(CI)L'); }
  ic(bin, '/grant', '*S-1-5-12:(OI)(CI)(RX)');
  buildSupervisor({ outDir: native });
  const built = verifyBuild(native, false);
  supR = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  if (!installed) return;
  measuredSha = sha(readFileSync(CODEX_SRC));
  identity = measuredSha === TRUSTED_CODEX_SHA256 ? 'TRUSTED' : 'CHANGED';
  codexCopy = join(bin, 'codex.exe');
  copyFileSync(CODEX_SRC, codexCopy); // the install lives under the user profile, which the restricted token cannot read
  assert.equal(sha(readFileSync(codexCopy)), measuredSha, 'the scratch copy is byte-identical to the installed file');

  registry = createVerifiedCapabilityRegistry();
  const good = [op('op.version', ['--version']), op('op.help', ['--help'])];
  const bad = [
    op('op.bypass', ['--dangerously-bypass-approvals-and-sandbox', '--version']),
    op('op.placeholder', ['--version', PROMPT_PLACEHOLDER]),
    op('op.notfixed', ['--version']), // valid manifest, but trusted composition does NOT list it as a fixed prompt-less operation
  ];
  const reg = await registry.register({ manifestJson: manifest(P, [...good, ...bad]), executablePath: codexCopy });
  assert.equal(reg.pluginId, P); assert.equal(reg.executable.sha256, measuredSha, 'the registry pins exactly the measured bytes'); assert.equal(reg.status.identityPinned, true);
  assert.equal(reg.status.selection, 'DISABLED'); assert.equal(reg.status.authorization, 'UNAUTHORIZED'); // registration is neither enablement nor authorization
  const all = [...good, ...bad].map((o) => ({ pluginId: P, operationId: o.id }));
  const catalog = await createOperationCatalogFromRegistry(registry, all);
  ledger = new SqliteLedger(join(run, 'db', 'ledger.sqlite'));
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: catalog.resolve });
  authority.registerApprovedProject(PROJECT, wt);
  const ch = authority.issuePairingChallenge(ORIGIN);
  principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
  const exp = new Date(Date.now() + 3600_000);
  for (const o of [...good, ...bad]) authority.grantOperation(principalId, PROJECT, P, o.id, 'read', exp);
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  git = createGitObserver({ gitExecutablePath: gitExe });
  driver = createFiniteCliDriver({
    pluginId: P, registry, supervisor: supR, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1',
    fixedNoPromptOperations: ['op.version', 'op.help', 'op.bypass', 'op.placeholder'],
    trustedEnvironment: { containmentRoot: homes, entries: { SystemDrive: DRIVE, LOCALAPPDATA: join(homes, 'local'), APPDATA: join(homes, 'roaming'), CODEX_HOME: join(homes, 'codex-home') } },
  });
  executor = new RunExecutor(ledger, authority, driver, git);
});

after(async () => {
  try { ledger?.close(); } catch { /* closed */ }
  await new Promise((r) => setTimeout(r, 500));
  if (run && existsSync(join(run, '.sw053-owner'))) rmSync(run, { recursive: true, force: true, maxRetries: 8, retryDelay: 300 });
});

describe('SW-053 Track A: installed Codex CLI, non-model metadata operations through the production path', () => {
  it('installed Codex identity: is it still the independently verified build? (an environment fact; never executes the binary)', (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    if (identity !== 'TRUSTED') return t.skip(NEEDS_TRUSTED());
    assert.equal(measuredSha, TRUSTED_CODEX_SHA256);
  });
  it('SW-066 independent integrity of the installed build: a recognised build carries a VALID vendor Authenticode signature (reads the file; never executes it)', (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    const known = identity === 'TRUSTED' ? 'codex-cli 0.167.0 (pinned)' : CANDIDATE_CODEX_BUILDS[measuredSha];
    if (!known) return t.skip(`UNRECOGNISED_CODEX_BUILD sha256=${measuredSha}: neither the pin nor a recorded candidate; nothing to verify against.`);
    // Operating-system signature check on the exact file that was measured (the scratch copy keeps the signature: it is a byte-identical copy).
    const ps = join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const out = execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', "$s = Get-AuthenticodeSignature -LiteralPath $env:SW066_FILE; $s.Status.ToString() + '|' + $s.SignerCertificate.Subject"], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 60000, env: { ...process.env, SW066_FILE: codexCopy } }).trim();
    const [status, subject] = out.split('|');
    assert.equal(status, 'Valid', 'the vendor signature must verify');
    assert.match(subject, /(^|, )O="?OpenAI OpCo, LLC"?(,|$)/, 'signed by the vendor organisation');
    log(`identity ${known} sha256=${measuredSha} authenticode=${status} real-runs=${identity === 'TRUSTED' ? 'ALLOWED' : 'GATED_PENDING_PIN_DECISION'}`);
  });
  for (const [label, opId, expect] of [['version', 'op.version', /codex-cli 0\.167\.0/], ['help', 'op.help', /Usage: codex/]]) {
    it(`${label}: pinned digest, fixed argv, restricted Job process, durable record, Git before/after`, async (t) => {
      if (!installed || !RUN_REAL) return t.skip('opt-in: set SW053_RUN_INSTALLED_CLI=1 (spends installed-CLI invocations)');
      if (identity !== 'TRUSTED') return t.skip(NEEDS_TRUSTED());
      const runId = await queue(P, opId);
      countCodexLaunch(label);
      const r = await executor.execute(principalId, runId);
      assert.equal(r.kind, 'FINISHED', JSON.stringify(r));
      assert.equal(r.lifecycleState, 'COMPLETED', JSON.stringify(r)); assert.equal(r.reason, 'PROCESS_EXITED_ZERO');
      const ev = ledger.getRunEvidence(runId);
      assert.deepEqual(ev.lifecycle.map((e) => e.state), ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING', 'COMPLETED']);
      assert.equal(ev.launch.executableSha256, TRUSTED_CODEX_SHA256);
      assert.equal(ev.launch.executionIdentity, 'RESTRICTED_LOW_INTEGRITY'); assert.equal(ev.launch.securityTier, 'PATH_CHECKS_ONLY');
      assert.equal(ev.launch.inputTransport, undefined, 'a prompt-less command must not claim a prompt transport');
      assert.equal(ev.outcome.processLaunched, true); assert.equal(ev.outcome.childTokenVerified, true); assert.equal(ev.outcome.treeTerminated, true);
      assert.equal(ev.outcome.exitCode, 0); assert.equal(ev.outcome.validationStatus, 'NOT_VERIFIED');
      assert.ok(ev.outcome.stdinStatus === 'NOT_REQUESTED');
      const text = ev.outputEvents.map((e) => e.payload?.text ?? '').join('\n');
      assert.match(text, expect);
      assert.equal(ev.git.before.status, 'OBSERVED'); assert.equal(ev.git.after.status, 'OBSERVED'); assert.equal(ev.git.after.clean, true);
      log(`CODEX ${label} run=${runId} exit=${ev.outcome.exitCode} stdoutBytes=${ev.outcome.stdoutBytes} stderrBytes=${ev.outcome.stderrBytes} sha256=${ev.launch.executableSha256} tokenVerified=${ev.outcome.childTokenVerified} tree=${ev.outcome.treeTerminated} first="${text.split(/\r?\n/)[0].slice(0, 60)}"`);
    });
  }

  it('a completed run cannot be replayed: no second launch, no extra installed-CLI process', async (t) => {
    if (!installed || !RUN_REAL) return t.skip('opt-in: set SW053_RUN_INSTALLED_CLI=1 (spends installed-CLI invocations)');
    if (identity !== 'TRUSTED') return t.skip(NEEDS_TRUSTED());
    const before = used();
    const runId = await queue(P, 'op.version');
    countCodexLaunch('replay-first');
    assert.equal((await executor.execute(principalId, runId)).lifecycleState, 'COMPLETED');
    const second = await executor.execute(principalId, runId); // refused before any process: not counted against the cap
    assert.deepEqual(second, { kind: 'CONFLICT', code: 'NOT_QUEUED' });
    assert.equal(used(), before + 1);
  });

  it('grant revoked after approval is honoured at launch: no process', async (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    const runId = await queue(P, 'op.help');
    const g = authority.authorizeLaunch(principalId, PROJECT, P, 'op.help');
    assert.ok(g, 'the grant exists before revocation'); assert.equal(authority.revokeGrant(g.grantId), true);
    const r = await executor.execute(principalId, runId); // no countCodexLaunch: it must NOT start a process
    assert.equal(r.kind, 'FAILED_BEFORE_LAUNCH'); assert.equal(r.reason, 'GRANT_DENIED_AT_LAUNCH');
    assert.equal(ledger.getRunEvidence(runId).outcome?.processLaunched ?? false, false);
  });

  it('refused before spawn: forbidden bypass flag, prompt placeholder in a fixed command, and an operation not declared fixed', async (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    for (const [opId, code] of [['op.bypass', 'PREPARE_TEMPLATE_UNSAFE'], ['op.placeholder', 'PREPARE_TEMPLATE_UNSAFE'], ['op.notfixed', 'PREPARE_TEMPLATE_UNSAFE']]) {
      const runId = await queue(P, opId);
      const r = await executor.execute(principalId, runId); // never counted: never spawns
      assert.equal(r.kind, 'FAILED_BEFORE_LAUNCH', opId); assert.equal(r.reason, code, opId);
      assert.equal(ledger.getRunEvidence(runId).outcome?.processLaunched ?? false, false, opId);
    }
  });

  it('unknown operation and a driver bound to an unregistered plugin never reach a process', async (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    const p = await driver.prepare('run.unknown-' + rid(), 'op.does-not-exist');
    assert.deepEqual(p, { ok: false, code: 'OPERATION_UNKNOWN' });
    const other = createFiniteCliDriver({ pluginId: 'plugin.not-registered', registry, supervisor: supR, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1' });
    assert.deepEqual(await other.prepare('run.unknown-' + rid(), 'op.version'), { ok: false, code: 'OPERATION_UNKNOWN' });
  });

  it('without fixedNoPromptOperations a placeholder-free template is still TEMPLATE_UNSAFE (an agent operation cannot silently drop its prompt)', async (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    const d = createFiniteCliDriver({ pluginId: P, registry, supervisor: supR, childTempDirectory: ctmp, outputProfile: 'codex-exec-jsonl-v1' });
    // op.version is a valid fixed command only when trusted composition says so; the default driver must refuse it.
    const p = await d.prepare('run.def-' + rid(), 'op.version');
    assert.equal(p.ok, false);
    assert.ok(p.code === 'TEMPLATE_UNSAFE', p.code);
  });

  it('changed executable bytes are refused before spawn (runs last: it mutates the scratch copy)', async (t) => {
    if (!installed) return t.skip('installed codex.exe not found');
    const fd = openSync(codexCopy, 'a'); writeSync(fd, Buffer.from([0])); closeSync(fd); // one appended byte changes the digest
    const runId = await queue(P, 'op.version');
    const r = await executor.execute(principalId, runId); // never counted: never spawns
    assert.equal(r.kind, 'FAILED_BEFORE_LAUNCH'); assert.equal(r.reason, 'PREPARE_EXECUTABLE_CHANGED');
    assert.equal(ledger.getRunEvidence(runId).outcome?.processLaunched ?? false, false);
    assert.ok(used() <= CODEX_CAP);
    log(`SUMMARY codexInvocations=${used()} cap=${CODEX_CAP}`);
  });
});
