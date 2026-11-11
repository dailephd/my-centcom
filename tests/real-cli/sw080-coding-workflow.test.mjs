import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { SqliteLedger, sha256Hex } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { CodingAuthority } from '../../apps/daemon/dist/projects/codingAuthority.js';
import { createGitEvidence } from '../../apps/daemon/dist/context/gitEvidence.js';
import { createTestExecutor } from '../../apps/daemon/dist/runtime/testExecution.js';
import { CodingWorkflowService } from '../../apps/daemon/dist/runs/codingWorkflowService.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { createProjectReadService } from '../../apps/daemon/dist/context/projectReadService.js';
import { validateProposal } from '../../apps/daemon/dist/context/changeProposal.js';
import { createProposalRecorder } from '../../apps/daemon/dist/context/proposalRecorder.js';
import { findGit } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { createWindowsJobSupervisor } from '../../apps/daemon/dist/runtime/windows/windowsJobSupervisor.js';
import { buildSupervisor, verifyBuild } from '../../apps/daemon/src/runtime/windows/buildSupervisor.mjs';

/**
 * SW-080 INTEGRATED CODING VERTICAL (opt-out of npm test: run explicitly). Real Git, a real disposable software project with a genuine defect and independently defined acceptance tests,
 * the real trusted workflow (authority -> proposal -> approval -> apply -> restricted-identity test run -> Git evidence -> commit -> immutable result).
 * THE PROPOSER IS SCRIPTED: this proves integration behaviour and every refusal, NOT real-model coding capability. (The Codex-driven proposal step is exercised in sw080-codex-propose.test.mjs.)
 */
const ROOT = fs.realpathSync.native(path.resolve(import.meta.dirname, '..', '..'));
const BASE = path.join(ROOT, '.switchyard-dev', 'cache', 'sw080', 'vertical');
const GIT = findGit();
const ORIGIN = 'chrome-extension://' + 'a'.repeat(32);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const g = (cwd, ...a) => execFileSync(GIT, ['-c', 'core.autocrlf=false', ...a], { cwd, windowsHide: true, shell: false, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: 'NUL', GIT_CONFIG_NOSYSTEM: '1' } }).trim();
const handles = []; let sup; let built; let supDir; let seq = 0;

before(() => {
  fs.mkdirSync(BASE, { recursive: true });
  supDir = path.join(BASE, 'native-' + crypto.randomBytes(3).toString('hex')); fs.mkdirSync(supDir, { recursive: true });
  buildSupervisor({ outDir: supDir }); built = verifyBuild(supDir, false);
  sup = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
  execFileSync(path.join(process.env.SystemRoot, 'System32', 'icacls.exe'), [supDir, '/grant', '*S-1-5-12:(OI)(CI)(RX)', '/Q'], { windowsHide: true, stdio: 'ignore' });
});
after(async () => { for (const h of handles.splice(0)) { try { await h.close?.(); } catch { /* closed */ } try { h.close?.(); } catch { /* closed */ } } });

const TEST_SRC = `import test from 'node:test';
import assert from 'node:assert/strict';
import { add } from '../src/calc.js';
test('adds two positives', () => assert.equal(add(2, 3), 5));
test('adds a negative', () => assert.equal(add(-1, 1), 0));
test('adds zero', () => assert.equal(add(0, 0), 0));
test('adds large numbers', () => assert.equal(add(1000000, 2345678), 3345678));
`;
const BUGGY = 'export const add = (a, b) => a - b;\n';
const FIXED = 'export const add = (a, b) => a + b;\n';

/** A disposable project: a genuine defect (add subtracts), 4 independent acceptance tests, a Git history; the full trusted stack around it. */
function scene() {
  const id = 'v' + (seq += 1) + '-' + crypto.randomBytes(3).toString('hex'); const d = path.join(BASE, id);
  const project = path.join(d, 'project'); fs.mkdirSync(path.join(project, 'src'), { recursive: true }); fs.mkdirSync(path.join(project, 'tests'));
  fs.writeFileSync(path.join(project, 'package.json'), '{"name":"demo","type":"module","private":true}\n'); fs.writeFileSync(path.join(project, 'src', 'calc.js'), BUGGY); fs.writeFileSync(path.join(project, 'tests', 'calc.test.js'), TEST_SRC);
  g(project, 'init', '-q'); g(project, 'add', '-A'); g(project, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'init');
  const root = fs.realpathSync.native(project); const head = g(root, 'rev-parse', 'HEAD');
  const ledger = new SqliteLedger(path.join(d, 'ledger.db')); handles.push(ledger);
  const t0 = Date.now();
  ledger.insertProject('project.v', root, new Date(t0).toISOString());
  ledger.insertChallenge('chal.1', ORIGIN, sha256Hex('C'), new Date(t0 + 120000).toISOString());
  assert.equal(ledger.redeemPairing({ challengeId: 'chal.1', origin: ORIGIN, codeSha256: sha256Hex('C'), nowMs: t0, principalId: 'prin.1', tokenSha256: sha256Hex('T'), tokenExpiresAtIso: new Date(t0 + 86400000).toISOString() }), 'OK');
  const runId = 'run.code.' + id;
  assert.equal(ledger.reserveIntent({ runId, principalId: 'prin.1', requestId: 'req.' + id, idempotencyKey: 'idem.' + id, fingerprint: sha256Hex('Fix the add function so that the tests pass'), projectId: 'project.v', pluginId: 'plugin.codex', operationId: 'op.exec',
    promptText: 'Fix the add function so that the tests pass', states: [{ state: 'CREATED', reason: 'T' }, { state: 'COMPLETED', reason: 'T' }], nowIso: new Date(t0).toISOString() }).kind, 'CREATED');
  const authority = new CodingAuthority({ ledger }); const git = createGitEvidence({ gitExecutablePath: GIT });
  const tests = createTestExecutor({ nodeExecutablePath: process.execPath, supervisor: sup }); handles.push(tests);
  const wf = new CodingWorkflowService({ ledger, authority, git, tests, telemetry: new ExecutionTelemetry(ledger), workspacesRoot: path.join(d, 'workspaces'), journalsRoot: path.join(d, 'journals'), testTempRoot: path.join(d, 'temp'), offlineDisposableProjectsRoot: BASE, offlineDisposableRunAllowed: () => true });
  const propose = (ops, summary = 'Fix add') => proposeVia({ d, root, runId, ops, summary });
  return { d, root, head, ledger, authority, git, tests, wf, runId, id, propose, grantPropose: () => authority.grant({ principalId: 'prin.1', projectId: 'project.v', runId, operation: 'PROPOSE', lifetimeMs: 600000 }) };
}

/** The scripted proposer: calls the REAL propose_change path (read service + validator + recorder + audit) against a private view copy of the project. */
function proposeVia({ d, root, runId, ops, summary, mutate }) {
  const viewDir = path.join(d, 'view-' + crypto.randomBytes(3).toString('hex')); const view = path.join(viewDir, 'v');
  fs.cpSync(root, view, { recursive: true, filter: (s) => !s.split(path.sep).includes('.git') }); const realView = fs.realpathSync.native(view);
  const capabilityId = 'cap.' + crypto.randomBytes(18).toString('base64url'); const now = Date.now();
  const cap = { protocol: 'my-centcom.project-read/1', capabilityId, projectId: 'project.v', runId, grantId: 'grant.v', canonicalRoot: realView, issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 600000).toISOString(),
    tools: ['list_project_entries', 'read_project_text', 'get_project_file_metadata', 'propose_change'], auditRequired: true, limits: { maxFileBytes: 1048576, maxReadBytes: 32768, maxListEntries: 200, maxRequests: 200, maxTotalResponseBytes: 524288 } };
  const capPath = path.join(viewDir, 'cap.json'); fs.writeFileSync(capPath, JSON.stringify(cap)); const auditPath = path.join(viewDir, 'audit.jsonl'); const proposalsDir = path.join(viewDir, 'mcp-proposals');
  const validate = (input, r) => { const v = validateProposal(input, { root: r }); return v.ok ? { ok: true, canonicalJson: v.canonicalJson, digest: v.digest, effect: v.effect } : { ok: false, code: String(v.code), message: v.message }; };
  const svc = createProjectReadService({ capabilityPath: capPath, auditPath, propose: { record: createProposalRecorder(proposalsDir), validate } }); assert.equal(svc.ok, true);
  const result = svc.value.call('propose_change', { summary, operations: typeof ops === 'function' ? ops(realView) : ops }); svc.value.stop();
  return { result, capabilityId, proposalsDir, auditText: fs.readFileSync(auditPath, 'utf8') };
}
const fixOps = (root) => [{ op: 'modify', path: 'src/calc.js', preimageSha256: sha(fs.readFileSync(path.join(root, 'src/calc.js'))), content: FIXED }];
const ingest = (s, p) => s.wf.ingestProposals({ principalId: 'prin.1', projectId: 'project.v', runId: s.runId, proposalsDir: p.proposalsDir, capabilityId: p.capabilityId, auditText: p.auditText });
async function pipeline(s, ops = fixOps, extra = {}) {
  assert.equal(s.grantPropose().ok, true);
  const p = s.propose(ops); assert.equal(p.result.ok, true, JSON.stringify(p.result)); const ing = ingest(s, p); assert.equal(ing.ok, true, JSON.stringify(ing)); assert.equal(ing.items[0].ok, true, JSON.stringify(ing));
  const pid = ing.items[0].proposalId; const view = s.wf.describeForApproval('prin.1', pid);
  const ap = s.wf.approve({ principalId: 'prin.1', proposalId: pid, shownDigest: view.digest }); assert.equal(ap.ok, true, JSON.stringify(ap));
  return { pid, view, ...extra };
}

describe('SW-080 integrated coding vertical (scripted proposer; real Git, workflow, restricted-identity tests)', () => {
  it('HAPPY PATH: instruction -> proposal -> review -> approve -> apply -> restricted tests PASS -> Git evidence matches -> explicit commit -> immutable result == Copy Result; the original project is untouched', { timeout: 240000 }, async () => {
    const s = scene();
    assert.equal(s.authority.authorize({ principalId: 'prin.1', projectId: 'project.v', runId: s.runId, operation: 'APPLY', scope: { proposalId: 'prop.' + 'x'.repeat(20), digest: sha('x') } }).code, 'NO_GRANT');
    const { pid, view } = await pipeline(s);
    assert.deepEqual({ status: view.status, destructive: view.effect.destructive, ops: view.operations.map((o) => o.op + ':' + o.path) }, { status: 'SUBMITTED', destructive: false, ops: ['modify:src/calc.js'] });
    assert.equal(view.operations[0].content, FIXED, 'the reviewer sees the exact new bytes');
    assert.equal(s.wf.describeForApproval('prin.1', pid).status, 'APPROVED');
    // nothing happens without the right step: a test before apply and a commit before authorization are refused
    assert.equal((await s.wf.test({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1', expectedMinTests: 4 })).code, 'NOT_APPLIED');
    const ap = s.wf.apply({ principalId: 'prin.1', proposalId: pid }); assert.equal(ap.ok, true, JSON.stringify(ap)); assert.equal(ap.state, 'APPLIED');
    assert.equal(g(s.root, 'status', '--porcelain'), '', 'the ORIGINAL project is untouched by the apply'); assert.equal(fs.readFileSync(path.join(s.root, 'src/calc.js'), 'utf8'), BUGGY);
    assert.equal(s.wf.commit({ principalId: 'prin.1', proposalId: pid }).code, 'NO_GRANT', 'a commit needs its own explicit authorization');
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1' }).ok, true);
    const t = await s.wf.test({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1', expectedMinTests: 4 }); assert.equal(t.ok, true, JSON.stringify(t));
    assert.deepEqual({ passed: t.passed, reasons: t.reasons, tests: t.summary.tests, pass: t.summary.pass, fail: t.summary.fail }, { passed: true, reasons: [], tests: 4, pass: 4, fail: 0 });
    assert.equal(s.wf.authorizeGitRead({ principalId: 'prin.1', proposalId: pid }).ok, true);
    const v = s.wf.verify({ principalId: 'prin.1', proposalId: pid }); assert.equal(v.ok, true); assert.equal(v.evidence.match, true); assert.equal(v.evidence.treeSha256, t.treeSha256, 'the tests ran on exactly the bytes Git now shows');
    assert.deepEqual(v.evidence.changes.map((c) => c.path), ['src/calc.js']);
    const ac = s.wf.authorizeCommit({ principalId: 'prin.1', proposalId: pid }); assert.equal(ac.ok, true);
    const c = s.wf.commit({ principalId: 'prin.1', proposalId: pid }); assert.equal(c.ok, true, JSON.stringify(c)); assert.equal(c.parent, s.head); assert.deepEqual(c.files, ['src/calc.js']);
    assert.equal(s.wf.commit({ principalId: 'prin.1', proposalId: pid }).ok, false, 'the commit grant is single use');
    const fin = s.wf.finalize({ principalId: 'prin.1', proposalId: pid }); assert.equal(fin.ok, true);
    const copy = s.wf.copyResult('prin.1', pid); assert.deepEqual(Buffer.from(copy.text, 'utf8'), Buffer.from(fin.result.text, 'utf8')); assert.equal(copy.sha256, sha(copy.text));
    assert.match(copy.text, /status: COMMITTED/); assert.match(copy.text, /passed=true tests=4 pass=4 fail=0/); assert.match(copy.text, /match=true/); assert.match(copy.text, new RegExp('commit: ' + c.commit)); assert.match(copy.text, /original project was not modified/);
    assert.equal(s.wf.copyResult('prin.2', pid), undefined, 'only the owner can copy the result');
    // the original project: same HEAD, same clean tree
    assert.equal(g(s.root, 'rev-parse', 'HEAD'), s.head); assert.equal(g(s.root, 'status', '--porcelain'), '');
    // the workspace holds the verified commit
    const ws = path.join(s.d, 'workspaces', pid, 'ws'); assert.equal(g(ws, 'rev-parse', 'HEAD'), c.commit); assert.equal(g(ws, 'status', '--porcelain'), '');
    // durable evidence: the whole coding chain verifies, and the test run has SW-068 telemetry
    assert.equal(s.ledger.verifyCodingChain().ok, true);
    const tr = JSON.parse(s.ledger.readCodingEvents({ subjectId: pid }).filter((e) => e.event === 'TEST_FINISHED').pop().detailJson).testRunId;
    const ev = new ExecutionTelemetry(s.ledger).exportEvidence({ runId: tr }, 'COMPLETED'); assert.ok(ev, 'execution evidence exists'); assert.equal(ev.driver, 'coding.test'); assert.equal(ev.classification.category, null);
    assert.ok(ev.events.some((e) => e.kind === 'STDOUT' && /# pass 4/.test(e.data)), 'the runner output is captured incrementally');
  });

  it('a WRONG fix is applied, tested, and the failing assertions block the commit (a clean exit would not have been enough)', { timeout: 240000 }, async () => {
    const s = scene(); const { pid } = await pipeline(s, (root) => [{ op: 'modify', path: 'src/calc.js', preimageSha256: sha(fs.readFileSync(path.join(root, 'src/calc.js'))), content: 'export const add = (a, b) => a * b;\n' }]);
    assert.equal(s.wf.apply({ principalId: 'prin.1', proposalId: pid }).ok, true);
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1' }).ok, true);
    const t = await s.wf.test({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1', expectedMinTests: 4 }); assert.equal(t.ok, true); assert.equal(t.passed, false); assert.ok(t.reasons.includes('ASSERTIONS_FAILED'), t.reasons.join());
    assert.equal(s.wf.authorizeCommit({ principalId: 'prin.1', proposalId: pid }).ok, true);
    assert.equal(s.wf.commit({ principalId: 'prin.1', proposalId: pid }).code, 'NO_PASSING_TEST'); assert.equal(g(path.join(s.d, 'workspaces', pid, 'ws'), 'rev-parse', 'HEAD'), s.head, 'nothing was committed');
  });

  it('a model-authored source file that tries to read the original project / user profile and write into the workspace cannot: the restricted identity is the confinement', { timeout: 240000 }, async () => {
    const s = scene(); const outsideRead = path.join(s.root, 'package.json'); const profileDir = os.homedir();
    const hostile = `import fs from 'node:fs';\nlet leaked = false;\nfor (const p of [${JSON.stringify(outsideRead)}, ${JSON.stringify(profileDir)}]) { try { fs.readFileSync(p); leaked = true; } catch { /* denied */ } try { fs.readdirSync(p); leaked = true; } catch { /* denied */ } }\n` +
      `try { fs.writeFileSync(new URL('../pwned.txt', import.meta.url), 'x'); leaked = true; } catch { /* denied */ }\ntry { fs.writeFileSync(new URL('./calc.js', import.meta.url), 'x'); leaked = true; } catch { /* denied */ }\nexport const add = (a, b) => (leaked ? Number.NaN : a + b);\n`;
    const { pid } = await pipeline(s, (root) => [{ op: 'modify', path: 'src/calc.js', preimageSha256: sha(fs.readFileSync(path.join(root, 'src/calc.js'))), content: hostile }]);
    assert.equal(s.wf.apply({ principalId: 'prin.1', proposalId: pid }).ok, true);
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1' }).ok, true);
    const t = await s.wf.test({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1', expectedMinTests: 4 }); assert.equal(t.ok, true, JSON.stringify(t));
    assert.equal(t.passed, true, 'every forbidden read/write was DENIED (leaked stayed false): ' + t.reasons.join());
    const ws = path.join(s.d, 'workspaces', pid, 'ws'); assert.equal(fs.existsSync(path.join(ws, 'pwned.txt')), false); assert.equal(fs.readFileSync(path.join(s.root, 'package.json'), 'utf8').includes('"demo"'), true);
    assert.equal(s.wf.authorizeGitRead({ principalId: 'prin.1', proposalId: pid }).ok, true);
    assert.equal(s.wf.verify({ principalId: 'prin.1', proposalId: pid }).evidence.match, true, 'nothing outside the proposal changed');
  });

  it('NEGATIVE: unauthorized writes, wrong order, unexpected test profile, stale approval, revoked grant and duplicate dispatch are all refused', { timeout: 240000 }, async () => {
    const s = scene(); assert.equal(s.grantPropose().ok, true);
    // a proposal that tries to write outside its authority never even reaches the ledger
    for (const [ops, code] of [[[{ op: 'create', path: '../../x.js', content: 'x' }], 'PATH_TRAVERSAL'], [[{ op: 'modify', path: 'tests/calc.test.js', preimageSha256: sha(TEST_SRC), content: '//' }], 'PATH_PROTECTED'], [[{ op: 'modify', path: 'package.json', preimageSha256: sha('x'), content: '{}' }], 'PATH_EXECUTION_CONFIG']]) {
      const p = s.propose(ops); assert.equal(p.result.error?.code ?? p.result.code, code);
    }
    // approval is for the shown digest only
    const p = s.propose(fixOps); const ing = ingest(s, p); const pid = ing.items[0].proposalId;
    assert.equal(s.wf.approve({ principalId: 'prin.1', proposalId: pid, shownDigest: sha('something else') }).code, 'DIGEST_MISMATCH');
    assert.equal(s.wf.apply({ principalId: 'prin.1', proposalId: pid }).code, 'NOT_APPROVED');
    assert.equal(s.wf.approve({ principalId: 'prin.2', proposalId: pid, shownDigest: ing.items[0].digest }).code, 'PROPOSAL_UNKNOWN', 'another principal cannot approve');
    // replayed proposal
    assert.equal(ingest(s, p).items[0].code, 'DUPLICATE_PROPOSAL');
    assert.equal(s.wf.approve({ principalId: 'prin.1', proposalId: pid, shownDigest: ing.items[0].digest }).ok, true);
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'shell-any;calc' }).code, 'NOT_APPLIED', 'tests cannot be authorized before apply');
    assert.equal(s.wf.approve({ principalId: 'prin.1', proposalId: pid, shownDigest: ing.items[0].digest }).code, 'NOT_PENDING', 'a replayed approval changes nothing');
    // duplicate dispatch: the second apply is refused and the workspace has exactly one journal
    const a1 = s.wf.apply({ principalId: 'prin.1', proposalId: pid }); assert.equal(a1.ok, true); const a2 = s.wf.apply({ principalId: 'prin.1', proposalId: pid }); assert.equal(a2.ok, false); assert.ok(['NOT_APPROVED'].includes(a2.code), a2.code);
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'shell-any;calc' }).code, 'SCOPE_INVALID', 'unexpected profile arguments cannot be authorized');
    // an unexpected test profile is a scope mismatch; an unknown profile has no meaning to the executor
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1' }).ok, true);
    assert.equal((await s.wf.test({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v2', expectedMinTests: 4 })).code, 'SCOPE_MISMATCH');
    assert.deepEqual(await s.tests.run({ runId: 'run.x', profileId: 'powershell', workspaceRoot: s.root, tempDir: s.d, expectedMinTests: 1 }), { refused: 'PROFILE_UNKNOWN' });
    // the commit is a separate authority: the approval did not grant it
    assert.equal(s.wf.commit({ principalId: 'prin.1', proposalId: pid }).code, 'NO_GRANT');
    assert.equal(g(s.root, 'status', '--porcelain'), '');
  });

  it('NEGATIVE: stale approval (the project moved on) and a changed preimage before ingest are refused; nothing is applied', { timeout: 240000 }, async () => {
    const s = scene(); const { pid } = await pipeline(s);
    fs.writeFileSync(path.join(s.root, 'README.md'), 'moved on\n'); g(s.root, 'add', '-A'); g(s.root, '-c', 'user.name=t', '-c', 'user.email=t@e.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'someone else committed');
    const r = s.wf.apply({ principalId: 'prin.1', proposalId: pid }); assert.deepEqual({ ok: r.ok, code: r.code }, { ok: false, code: 'PROJECT_CHANGED' });
    assert.equal(s.ledger.getCodingProposal(pid).status, 'REJECTED'); assert.equal(fs.existsSync(path.join(s.d, 'workspaces', pid, 'ws')), false, 'no workspace was even created');
    const s2 = scene(); assert.equal(s2.grantPropose().ok, true); const p2 = s2.propose(fixOps); fs.writeFileSync(path.join(s2.root, 'src/calc.js'), 'export const add = () => 0;\n'); g(s2.root, 'add', '-A'); g(s2.root, '-c', 'user.name=t', '-c', 'user.email=t@e.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'edit');
    assert.equal(ingest(s2, p2).items[0].code, 'PREIMAGE_MISMATCH');
  });

  it('NEGATIVE: revoked grants stop apply; an unaudited, forged or foreign envelope is never ingested', { timeout: 240000 }, async () => {
    const s = scene(); const { pid } = await pipeline(s); assert.ok(s.authority.revokeRun(s.runId) >= 1);
    const r = s.wf.apply({ principalId: 'prin.1', proposalId: pid }); assert.deepEqual({ ok: r.ok, code: r.code }, { ok: false, code: 'GRANT_REVOKED' }); assert.equal(s.ledger.getCodingProposal(pid).status, 'APPROVED');
    const s2 = scene(); assert.equal(s2.grantPropose().ok, true); const p = s2.propose(fixOps); assert.equal(p.result.ok, true, JSON.stringify(p.result));
    const file = fs.readdirSync(p.proposalsDir)[0]; const env = JSON.parse(fs.readFileSync(path.join(p.proposalsDir, file), 'utf8'));
    const unaudited = ingest(s2, { ...p, auditText: p.auditText.split('\n').filter((l) => !l.includes('propose_change')).join('\n') }); assert.deepEqual({ ok: unaudited.ok, code: unaudited.code }, { ok: false, code: 'AUDIT_UNTRUSTED' }, 'removing an event without recomputing the hash chain is rejected');
    fs.writeFileSync(path.join(p.proposalsDir, file), JSON.stringify({ ...env, canonicalJson: env.canonicalJson.replace('a + b', 'a * b') })); assert.equal(ingest(s2, p).items[0].code, 'ENVELOPE_INVALID');
    fs.writeFileSync(path.join(p.proposalsDir, file), JSON.stringify({ ...env, runId: 'run.someone.else' })); assert.equal(ingest(s2, p).items[0].code, 'ENVELOPE_INVALID');
    fs.writeFileSync(path.join(p.proposalsDir, file), JSON.stringify(env)); assert.equal(ingest(s2, { ...p, auditText: p.auditText + '{"v":1,"broken' }).code, 'AUDIT_UNTRUSTED');
    assert.equal(ingest(s2, p).items[0].ok, true, 'the genuine envelope is accepted');
    const s3 = scene(); assert.equal(ingest(s3, { ...p, capabilityId: p.capabilityId }).code, 'NO_GRANT', 'ingestion needs a PROPOSE grant for the run');
  });

  it('NEGATIVE: executable tampering — the pinned interpreter is re-hashed before every launch', { timeout: 120000 }, async () => {
    const s = scene(); const fake = path.join(s.d, 'bin', 'node.exe'); fs.mkdirSync(path.dirname(fake), { recursive: true }); fs.writeFileSync(fake, 'MZ pinned bytes');
    const ex = createTestExecutor({ nodeExecutablePath: fake, supervisor: sup }); handles.push(ex);
    fs.writeFileSync(fake, 'MZ tampered bytes!');
    const r = await ex.run({ runId: 'run.tamper', profileId: 'node-test-v1', workspaceRoot: s.root, tempDir: s.d, expectedMinTests: 1 });
    assert.deepEqual(r, { refused: 'EXECUTABLE_DIGEST_MISMATCH' });
  });

  it('PROCESS CRASH mid-apply: recovery rolls back from the journal, never re-applies, and the proposal ends in a truthful terminal state', { timeout: 240000 }, async () => {
    const s = scene(); const { pid } = await pipeline(s);
    const { SimulatedCrash } = await import('../../apps/daemon/dist/runs/changeApplier.js');
    assert.throws(() => s.wf.apply({ principalId: 'prin.1', proposalId: pid, faults: { before: (stage) => { if (stage === 'AFTER_START') throw new SimulatedCrash('daemon died'); } } }), SimulatedCrash);
    assert.equal(s.ledger.getCodingProposal(pid).status, 'APPLY_UNCERTAIN');
    const rec = s.wf.recover([pid]); assert.deepEqual(rec.map((r) => ({ found: r.found, state: r.state })), [{ found: true, state: 'ROLLED_BACK' }]);
    assert.equal(s.ledger.getCodingProposal(pid).status, 'ROLLED_BACK'); assert.equal(g(path.join(s.d, 'workspaces', pid, 'ws'), 'status', '--porcelain'), '');
    assert.equal(s.wf.apply({ principalId: 'prin.1', proposalId: pid }).ok, false, 'a rolled-back proposal is never silently applied again');
  });

  it('a workspace tampered after the apply is detected: the tests refuse to run on bytes nobody approved', { timeout: 240000 }, async () => {
    const s = scene(); const { pid } = await pipeline(s); assert.equal(s.wf.apply({ principalId: 'prin.1', proposalId: pid }).ok, true);
    const ws = path.join(s.d, 'workspaces', pid, 'ws'); fs.writeFileSync(path.join(ws, 'src', 'backdoor.js'), 'export const x = 1;\n');
    assert.equal(s.wf.authorizeTest({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1' }).ok, true);
    assert.equal((await s.wf.test({ principalId: 'prin.1', proposalId: pid, profileId: 'node-test-v1', expectedMinTests: 4 })).code, 'WORKSPACE_DIVERGED');
    assert.equal(s.wf.authorizeGitRead({ principalId: 'prin.1', proposalId: pid }).ok, true);
    assert.equal(s.wf.verify({ principalId: 'prin.1', proposalId: pid }).evidence.match, false);
  });
});
