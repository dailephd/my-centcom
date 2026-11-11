import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { TaskVerdictSchema } from '../../packages/contracts/dist/index.js';
import { classifyExecution, assessTaskVerdict, PROVIDER_RULES, PROVIDER_TOOL_RULES } from '../../apps/daemon/dist/runtime/executionDiagnostics.js';
import { createAcceptanceRecorder, cleanupScratch, purgeExpiredEvidence, evidenceBase, CLEANUP_CONFIRMATION } from '../fixtures/sw071AcceptanceRecorder.mjs';

/**
 * SW-071: process success, model completion, tool success and task correctness are SEPARATE verdict dimensions, and an acceptance run keeps its evidence whatever fails.
 * DETERMINISTIC and OFFLINE: synthetic redacted evidence rows (the exact shapes the SW-070 run produced) and a temporary evidence root inside the project. No model, no network.
 * The duplicate-Run requirement (8) is proven through the REAL production path in tests/real-cli/sw067-codex-acceptance.test.mjs (non-model PROBE phase), not simulated here.
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const TMP = path.join(ROOT, '.switchyard-dev', 'cache', 'sw071', 'unit-' + crypto.randomBytes(4).toString('hex'));
fs.mkdirSync(TMP, { recursive: true });
after(() => { fs.rmSync(TMP, { recursive: true, force: true }); });

const PROFILE = 'codex-exec-jsonl-v1';
const ev = (seq, kind, data) => ({ seq, ts: '2026-11-08T00:00:00.000Z', kind, stage: null, data, truncated: false });
const FIN = (o = {}) => ({ kind: 'FINISHED', processOutcome: 'EXITED', processLaunched: true, exitCode: 0, treeTerminated: true, childTokenVerified: true, stdinStatus: 'DELIVERED_EOF', hasFinalMessage: true, unparsedLines: 0, ...o });
const REFUSAL = ev(11, 'STDERR', 'codex_core::tools::router: error=exec_command failed: CreateProcess { message: Rejected("`powershell.exe -Command \'Get-Content -LiteralPath inventory.txt\'` rejected: blocked by policy") }');
const START = (n) => ev(n, 'STDOUT', '{"type":"item.started","item":{"id":"item_1","type":"command_execution","command":"[OMITTED 38 chars]","status":"in_progress"}}');
const DONE = (n, o = '"exit_code":0,"status":"completed"') => ev(n, 'STDOUT', `{"type":"item.completed","item":{"id":"item_1","type":"command_execution","command":"[OMITTED 38 chars]","aggregated_output":"[OMITTED 61 chars]",${o}}}`);
const MSG = (n) => ev(n, 'STDOUT', '{"type":"item.completed","item":{"id":"item_2","type":"agent_message","text":"[OMITTED 55 chars]"}}');
const verdict = (observed, events, answerCorrect, lifecycleState = 'COMPLETED') => {
  const classification = classifyExecution({ outputProfile: PROFILE, lifecycleState, observed, events, lastStage: 'OUTCOME_COMMITTED' });
  const v = assessTaskVerdict({ outputProfile: PROFILE, classification, observed, events, ...(answerCorrect === undefined ? {} : { answerCorrect }) });
  assert.deepEqual(TaskVerdictSchema.parse(v), v, 'the verdict satisfies the shared contract');
  return { v, classification };
};

describe('SW-071 verdict dimensions (classification of what actually happened)', () => {
  it('1. process exits 0 but the model fails the task: process SUCCEEDED, answer INCORRECT, never "success"', () => {
    const { v, classification } = verdict(FIN(), [MSG(3)], false);
    assert.equal(classification.category, null); // the process-health taxonomy stays honest about the process
    assert.deepEqual([v.process, v.model, v.answer, v.repositoryInspection], ['SUCCEEDED', 'COMPLETED', 'INCORRECT', 'NOT_PROVEN']);
    assert.equal(v.tool, 'NOT_REQUESTED');
  });

  it('2. Codex refuses a read-only tool request (the exact SW-070 router line): tool REFUSED, the process still SUCCEEDED, inspection REFUSED', () => {
    const { v } = verdict(FIN(), [ev(2, 'STDOUT', '{"type":"thread.started"}'), REFUSAL, MSG(12)], false);
    assert.deepEqual([v.process, v.model, v.tool, v.repositoryInspection], ['SUCCEEDED', 'COMPLETED', 'REFUSED', 'REFUSED']);
    assert.deepEqual(v.toolCounts, { requested: 1, completed: 0, refused: 1, failed: 0 });
    assert.deepEqual(v.toolEvidenceSeq, [11]);
  });

  it('3. a read-only tool succeeds but the model answers wrongly: tool SUCCEEDED, answer INCORRECT, inspection NOT_PROVEN', () => {
    const { v } = verdict(FIN(), [START(4), DONE(5), MSG(6)], false);
    assert.deepEqual([v.tool, v.answer, v.repositoryInspection], ['SUCCEEDED', 'INCORRECT', 'NOT_PROVEN']);
    assert.deepEqual(v.toolCounts, { requested: 1, completed: 1, refused: 0, failed: 0 });
  });

  it('a completed tool call AND a correct independently-computed answer is the ONLY way to PROVEN', () => {
    assert.equal(verdict(FIN(), [START(4), DONE(5), MSG(6)], true).v.repositoryInspection, 'PROVEN');
    assert.equal(verdict(FIN(), [START(4), DONE(5), MSG(6)], undefined).v.repositoryInspection, 'NOT_PROVEN'); // not checked is not proven
    assert.equal(verdict(FIN(), [MSG(6)], true).v.repositoryInspection, 'NOT_PROVEN'); // a correct answer with no tool call is a guess or a leak, not an inspection
  });

  it('10. a denied tool call can NEVER be reported as a successful repository inspection, even when the answer happens to be right', () => {
    const { v } = verdict(FIN(), [START(4), REFUSAL, MSG(12)], true);
    assert.equal(v.tool, 'REFUSED'); assert.equal(v.repositoryInspection, 'REFUSED'); assert.notEqual(v.repositoryInspection, 'PROVEN');
    // a declined command item is a refusal as well
    const declined = verdict(FIN(), [START(4), DONE(5, '"status":"declined"'), MSG(6)], true).v;
    assert.deepEqual([declined.tool, declined.repositoryInspection], ['REFUSED', 'REFUSED']);
    // refusal then a permitted retry that completed: the read DID happen, and the mixed history stays visible
    const retried = verdict(FIN(), [START(4), REFUSAL, START(13), DONE(14), MSG(15)], true).v;
    assert.deepEqual([retried.tool, retried.repositoryInspection], ['PARTIAL', 'PROVEN']);
  });

  it('a permitted tool that ran and failed is FAILED (not REFUSED); a different provider profile reports NOT_OBSERVED rather than guessing', () => {
    assert.equal(verdict(FIN(), [START(4), DONE(5, '"exit_code":2,"status":"failed"'), MSG(6)], false).v.tool, 'FAILED');
    assert.equal(verdict(FIN(), [ev(3, 'STDERR', 'codex_core::tools::router: error=exec_command failed: spawn error')], false).v.tool, 'FAILED');
    const other = assessTaskVerdict({ outputProfile: 'some-other-profile', classification: classifyExecution({ outputProfile: null, lifecycleState: 'COMPLETED', observed: FIN(), events: [REFUSAL], lastStage: 'OUTCOME_COMMITTED' }), observed: FIN(), events: [REFUSAL], answerCorrect: true });
    assert.deepEqual([other.tool, other.repositoryInspection], ['NOT_OBSERVED', 'NOT_PROVEN']);
  });

  it('7. the process crashes before any terminal event: process NOT_OBSERVED, model NOT_OBSERVED, tool NOT_OBSERVED, classified UNKNOWN_OUTCOME', () => {
    const { v, classification } = verdict({ kind: 'NONE' }, [START(4)], undefined, 'RUNNING');
    assert.equal(classification.category, 'UNKNOWN_OUTCOME');
    assert.deepEqual([v.process, v.model, v.tool, v.answer, v.repositoryInspection], ['NOT_OBSERVED', 'NOT_OBSERVED', 'NOT_OBSERVED', 'NOT_CHECKED', 'NOT_PROVEN']);
    // and a run that exits non-zero without a final message is a process FAILURE, with the model dimension saying no answer was produced
    const crashed = verdict(FIN({ exitCode: 1, hasFinalMessage: false }), [], false, 'FAILED');
    assert.deepEqual([crashed.v.process, crashed.v.model], ['FAILED', 'NO_FINAL_MESSAGE']);
  });

  it('the tool rules are pinned per output profile exactly like PROVIDER_RULES (a new profile must declare its tool wording or accept NOT_OBSERVED)', () => {
    assert.equal(Object.isFrozen(PROVIDER_TOOL_RULES), true);
    for (const k of Object.keys(PROVIDER_TOOL_RULES)) assert.ok(Object.prototype.hasOwnProperty.call(PROVIDER_RULES, k), `${k} needs a PROVIDER_RULES entry`);
  });

  it('no prompt, answer or credential can enter a verdict: it carries categories, counts and evidence sequence numbers only', () => {
    const { v } = verdict(FIN(), [START(4), DONE(5), MSG(6)], true);
    const text = JSON.stringify(v);
    for (const leak of ['inventory', 'ORCHID', 'Get-Content', 'Bearer']) assert.equal(text.includes(leak), false);
  });
});

describe('SW-071 acceptance evidence retention (no failure may erase evidence or skip independent checks)', () => {
  const mk = (label) => createAcceptanceRecorder({ root: TMP, label });
  const read = (rec, f) => JSON.parse(fs.readFileSync(path.join(rec.dir, f), 'utf8'));

  it('4. model output is present but the result snapshot is missing: that check FAILS, its dependent is SKIPPED (not passed), independent Git/process checks still run, evidence is kept', async () => {
    const rec = mk('case4');
    await rec.check('model_completed', () => true);
    await rec.check('immutable_result_snapshot_persisted', () => { throw new Error('no return snapshot'); });
    await rec.check('result_returned_through_my_centcom_raw', () => true, { dependsOn: ['immutable_result_snapshot_persisted'] });
    await rec.check('git_independent_unchanged', () => true);
    rec.finish();
    const names = Object.fromEntries(read(rec, 'verdict.json').checks.map((c) => [c.name, c.status]));
    assert.deepEqual(names, { model_completed: 'PASS', immutable_result_snapshot_persisted: 'FAIL', result_returned_through_my_centcom_raw: 'SKIPPED_DEPENDENCY', git_independent_unchanged: 'PASS' });
    assert.throws(() => rec.assertAll(), /immutable_result_snapshot_persisted/);
    assert.ok(fs.existsSync(path.join(rec.dir, 'verdict.json')));
  });

  it('5. Git verification fails after model completion: recorded as a failure, the answer and persistence results are still recorded as passes', async () => {
    const rec = mk('case5');
    await rec.check('answer_matches_independent_ground_truth', () => true);
    await rec.check('immutable_result_snapshot_persisted', () => true);
    await rec.check('git_independent_unchanged', () => { throw new Error('status was not empty: M inventory.txt'); });
    await rec.check('no_staged_codex_process_left', () => true);
    rec.finish();
    const v = read(rec, 'verdict.json');
    assert.deepEqual(v.summary, { pass: 3, fail: 1, skipped: 0 });
    assert.deepEqual(rec.failed(), ['git_independent_unchanged']);
    assert.throws(() => rec.assertAll(), /git_independent_unchanged/);
  });

  it('6. an assertion fails before final acceptance: the verdict is already on disk (incomplete) and every later check still ran; nothing throws out of check()', async () => {
    const rec = mk('case6');
    await rec.check('answer_matches_independent_ground_truth', () => { assert.equal('wrong', 'right'); });
    // before finish(): the evidence is already durable and honestly marked incomplete
    const mid = read(rec, 'verdict.json');
    assert.equal(mid.complete, false); assert.ok(fs.existsSync(path.join(rec.dir, 'IN_PROGRESS')));
    await rec.check('git_independent_unchanged', () => true);
    await rec.check('exactly_one_model_invocation', () => true);
    rec.finish();
    const v = read(rec, 'verdict.json');
    assert.equal(v.complete, true); assert.equal(fs.existsSync(path.join(rec.dir, 'IN_PROGRESS')), false);
    assert.deepEqual(v.checks.map((c) => c.status), ['FAIL', 'PASS', 'PASS']);
    assert.throws(() => rec.assertAll(), /acceptance failed: answer_matches_independent_ground_truth/);
  });

  it('9. a failed run retains its diagnostic evidence (redacted artifacts, dimensions, failure detail) and cleanup refuses to remove it', async () => {
    const scratch = path.join(TMP, 'scratch-case9'); fs.mkdirSync(scratch, { recursive: true }); fs.writeFileSync(path.join(scratch, 'ledger.db'), 'x');
    const rec = mk('case9');
    rec.trackScratch(scratch);
    rec.dimension('taskVerdict', verdict(FIN(), [START(4), REFUSAL, MSG(12)], false).v);
    rec.artifact('execution-evidence-export.json', { events: [{ seq: 1, data: 'redacted' }] });
    await rec.check('tool_request_permitted_and_completed', () => { throw new Error('Authorization: Bearer abc.def-123 was refused for sk-ABCDEF0123456789abcdef'); });
    rec.finish();
    const raw = fs.readFileSync(path.join(rec.dir, 'verdict.json'), 'utf8');
    assert.equal(raw.includes('abc.def-123'), false); assert.equal(raw.includes('sk-ABCDEF'), false, 'failure detail is redacted');
    assert.ok(fs.existsSync(path.join(rec.dir, 'execution-evidence-export.json')));
    assert.equal(read(rec, 'verdict.json').dimensions.taskVerdict.tool, 'REFUSED');
    // no confirmation, no cleanup; with confirmation only the scratch goes, never the evidence
    assert.deepEqual(cleanupScratch({ root: TMP, label: 'case9' }), { ok: false, reason: 'CONFIRMATION_REQUIRED' });
    assert.deepEqual(cleanupScratch({ root: TMP, label: 'case9', confirm: 'yes' }), { ok: false, reason: 'CONFIRMATION_REQUIRED' });
    assert.equal(fs.existsSync(scratch), true);
    const r = cleanupScratch({ root: TMP, label: 'case9', confirm: CLEANUP_CONFIRMATION, env: {} });
    assert.equal(r.ok, true); assert.equal(fs.existsSync(scratch), false, 'scratch removed');
    assert.ok(fs.existsSync(path.join(rec.dir, 'verdict.json')) && fs.existsSync(path.join(rec.dir, 'execution-evidence-export.json')), 'evidence survives cleanup');
  });

  it('cleanup cannot erase evidence DURING acceptance: refused while acceptance runs, while the run is in progress, before a verdict exists, for an unknown or hostile label', async () => {
    const scratch = path.join(TMP, 'scratch-guard'); fs.mkdirSync(scratch, { recursive: true });
    const rec = mk('guard');
    rec.trackScratch(scratch);
    assert.deepEqual(cleanupScratch({ root: TMP, label: 'guard', confirm: CLEANUP_CONFIRMATION, env: {} }), { ok: false, reason: 'RUN_IN_PROGRESS' });
    rec.finish();
    assert.deepEqual(cleanupScratch({ root: TMP, label: 'guard', confirm: CLEANUP_CONFIRMATION, env: { SW067_MODEL: '1' } }), { ok: false, reason: 'ACCEPTANCE_RUNNING' });
    assert.deepEqual(cleanupScratch({ root: TMP, label: '../guard', confirm: CLEANUP_CONFIRMATION, env: {} }), { ok: false, reason: 'INVALID_LABEL' });
    assert.deepEqual(cleanupScratch({ root: TMP, label: 'nope', confirm: CLEANUP_CONFIRMATION, env: {} }), { ok: false, reason: 'NO_SUCH_RUN' });
    fs.rmSync(path.join(rec.dir, 'verdict.json'));
    assert.deepEqual(cleanupScratch({ root: TMP, label: 'guard', confirm: CLEANUP_CONFIRMATION, env: {} }), { ok: false, reason: 'NO_VERDICT' });
    assert.equal(fs.existsSync(scratch), true);
  });

  it('cleanup never deletes outside the project root, the project root itself or an evidence directory, even if listed in scratch.json', () => {
    const rec = mk('hostile'); rec.finish();
    const outside = path.join(path.dirname(TMP), 'sw071-outside-' + crypto.randomBytes(3).toString('hex'));
    fs.mkdirSync(outside); fs.writeFileSync(path.join(outside, 'keep.txt'), 'x');
    fs.writeFileSync(path.join(rec.dir, 'scratch.json'), JSON.stringify([outside, rec.dir, TMP, path.dirname(TMP)]));
    const r = cleanupScratch({ root: TMP, label: 'hostile', confirm: CLEANUP_CONFIRMATION, env: {} });
    assert.equal(r.ok, true); assert.equal(r.removed.length, 0); assert.equal(r.refused.length, 4);
    assert.ok(fs.existsSync(path.join(outside, 'keep.txt')) && fs.existsSync(rec.dir));
    fs.rmSync(outside, { recursive: true, force: true });
  });

  it('only EXPIRED evidence can be purged (30 days), never one in progress', () => {
    const fresh = mk('fresh'); fresh.finish();
    const old = mk('old'); old.finish();
    const live = mk('live'); // in progress
    const longAgo = Date.now() + 31 * 86_400_000;
    assert.deepEqual(purgeExpiredEvidence({ root: TMP, nowMs: Date.now() }).filter((n) => ['fresh', 'old', 'live'].includes(n)), []);
    const purged = purgeExpiredEvidence({ root: TMP, nowMs: longAgo });
    assert.ok(purged.includes('old') && purged.includes('fresh'));
    assert.equal(purged.includes('live'), false); assert.ok(fs.existsSync(live.dir));
    assert.ok(evidenceBase(TMP).includes('acceptance'));
  });
});

describe('SW-071 the REAL SW-070 evidence (when the local, ignored export is present)', () => {
  const f = path.join(ROOT, '.switchyard-dev', 'cache', 'sw070', 'execution-evidence-export.json');
  it('the recorded SW-070 run is process SUCCEEDED, model COMPLETED, tool REFUSED, inspection REFUSED (answer judged incorrect from the recorded outcome)', (t) => {
    if (!fs.existsSync(f)) return t.skip('local SW-070 evidence export not present');
    const exp = JSON.parse(fs.readFileSync(f, 'utf8'));
    const observed = FIN();
    const classification = classifyExecution({ outputProfile: exp.outputProfile, lifecycleState: 'COMPLETED', observed, events: exp.events, lastStage: 'OUTCOME_COMMITTED' });
    const v = assessTaskVerdict({ outputProfile: exp.outputProfile, classification, observed, events: exp.events, answerCorrect: false });
    assert.deepEqual([v.process, v.model, v.tool, v.answer, v.repositoryInspection], ['SUCCEEDED', 'COMPLETED', 'REFUSED', 'INCORRECT', 'REFUSED']);
    assert.ok(v.toolCounts.refused >= 1 && v.toolCounts.completed === 0);
  });
});
