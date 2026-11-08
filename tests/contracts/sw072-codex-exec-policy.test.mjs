import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { codexUnmatchedCommandDecision, codexExecEffectivePolicy, predictCodexUnmatchedCommand, classifyExecution, assessTaskVerdict } from '../../apps/daemon/dist/runtime/executionDiagnostics.js';
import { PRODUCTION_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { modelRunGate } from '../fixtures/sw071AcceptanceRecorder.mjs';

/**
 * SW-072: the Codex 0.167.0 rule-unmatched command policy (codex-rs/core/src/exec_policy.rs, render_decision_for_unmatched_command_for_platform, tag rust-v0.167.0) as a pinned MODEL.
 * Deterministic and offline. The model is a SOURCE-LEVEL explanation; the optional real-binary section below checks, with the staged Codex and no model, that the inputs the model
 * depends on are what the reviewed argv really produces (approval never, read-only, Windows sandbox selection disabled).
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const BASE = { windowsHost: true, sandboxLevel: 'disabled', profileManaged: true, filesystem: 'restricted', approval: 'never', dangerousCommand: false };
const PROFILE_ARGV = PRODUCTION_PROFILES['codex-exec-readonly-stdin'].buildArgs([]);

describe('SW-072 Codex unmatched-command decision (pinned to rust-v0.167.0)', () => {
  it('Windows + sandbox DISABLED + managed RESTRICTED filesystem + approval NEVER => FORBIDDEN (the SW-070 refusal)', () => {
    assert.equal(codexUnmatchedCommandDecision(BASE), 'forbidden');
  });

  it('each of the four conditions is necessary: removing any one changes the outcome', () => {
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, windowsHost: false }), 'allow');             // not Windows
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, sandboxLevel: 'unelevated' }), 'allow');     // an enforcing Windows sandbox backend exists
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, sandboxLevel: 'elevated' }), 'allow');
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, profileManaged: false }), 'allow');          // not a managed profile
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, filesystem: 'unrestricted', profileManaged: true }), 'allow'); // no filesystem restriction to enforce
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, approval: 'on-request' }), 'prompt');        // a human could approve; headless exec cannot
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, approval: 'unless-trusted' }), 'prompt');
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, approval: 'granular' }), 'prompt');
  });

  it('a dangerous-command match is forbidden under approval never even with an enforcing sandbox, and prompts otherwise', () => {
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, sandboxLevel: 'unelevated', dangerousCommand: true }), 'forbidden');
    assert.equal(codexUnmatchedCommandDecision({ ...BASE, sandboxLevel: 'unelevated', dangerousCommand: true, approval: 'on-request' }), 'prompt');
  });

  it('with an enforcing sandbox the remaining approval modes behave as in the source (never=allow, unless-trusted=prompt, on-request restricted=allow unless an override is requested)', () => {
    const u = { ...BASE, sandboxLevel: 'unelevated' };
    assert.deepEqual([u, { ...u, approval: 'unless-trusted' }, { ...u, approval: 'on-request' }, { ...u, approval: 'on-request', requestsSandboxOverride: true }].map(codexUnmatchedCommandDecision), ['allow', 'prompt', 'allow', 'prompt']);
  });

  it('the REVIEWED production argv resolves to exactly the forbidding inputs, so a rule-unmatched read command is predicted FORBIDDEN', () => {
    assert.deepEqual(codexExecEffectivePolicy(PROFILE_ARGV), { approval: 'never', sandboxLevel: 'disabled', profileManaged: true, filesystem: 'restricted' });
    assert.equal(predictCodexUnmatchedCommand(PROFILE_ARGV), 'forbidden');
    // the other reviewed profiles' argv are irrelevant to this; what matters is that adding a Windows sandbox level is the ONLY argv-level change that moves the prediction
    assert.equal(predictCodexUnmatchedCommand([...PROFILE_ARGV, '-c', 'windows.sandbox="unelevated"']), 'allow');
    assert.equal(predictCodexUnmatchedCommand([...PROFILE_ARGV, '-c', 'windows.sandbox="disabled"']), 'forbidden');
    assert.equal(codexExecEffectivePolicy(['exec', '--sandbox', 'danger-full-access']).filesystem, 'unrestricted'); // the forbidden bypass, shown only to pin that it is a different input
  });

  it('the model-run gate cannot be opened by a hand-edited readiness record while the reviewed argv still predicts a refusal', () => {
    const verified = { toolPolicy: 'VERIFIED' };
    const blocked = modelRunGate({ readiness: verified, argv: PROFILE_ARGV, predict: predictCodexUnmatchedCommand });
    assert.equal(blocked.allowed, false); assert.equal(blocked.predicted, 'forbidden');
    assert.equal(modelRunGate({ readiness: { toolPolicy: 'UNRESOLVED' }, argv: [...PROFILE_ARGV, '-c', 'windows.sandbox="unelevated"'], predict: predictCodexUnmatchedCommand }).allowed, false, 'a predicted allow still needs VERIFIED readiness');
    assert.equal(modelRunGate({ readiness: undefined, argv: PROFILE_ARGV, predict: predictCodexUnmatchedCommand }).allowed, false);
    assert.equal(modelRunGate({ readiness: verified, argv: [...PROFILE_ARGV, '-c', 'windows.sandbox="unelevated"'], predict: predictCodexUnmatchedCommand }).allowed, true);
  });

  it('the recorded SW-070 symptom is exactly the source-predicted refusal and is reported as a REFUSED tool, never as an inspection', () => {
    const ev = (seq, kind, data) => ({ seq, ts: 't', kind, stage: null, data, truncated: false });
    const events = [ev(11, 'STDERR', 'codex_core::tools::router: error=exec_command failed: CreateProcess { message: Rejected("`powershell.exe -Command \'Get-Content -LiteralPath inventory.txt\'` rejected: blocked by policy") }')];
    const observed = { kind: 'FINISHED', processOutcome: 'EXITED', processLaunched: true, exitCode: 0, treeTerminated: true, childTokenVerified: true, stdinStatus: 'DELIVERED_EOF', hasFinalMessage: true, unparsedLines: 0 };
    const classification = classifyExecution({ outputProfile: 'codex-exec-jsonl-v1', lifecycleState: 'COMPLETED', observed, events, lastStage: 'OUTCOME_COMMITTED' });
    const v = assessTaskVerdict({ outputProfile: 'codex-exec-jsonl-v1', classification, observed, events, answerCorrect: false });
    assert.deepEqual([v.tool, v.repositoryInspection, predictCodexUnmatchedCommand(PROFILE_ARGV)], ['REFUSED', 'REFUSED', 'forbidden']);
  });
});

describe('SW-072 the staged Codex binary produces the inputs the model depends on (no model; skipped when the staged build is absent)', () => {
  const exe = path.join(ROOT, '.switchyard-data', 'agents', 'codex-0.167.0-win32-x64', 'bin', 'codex.exe');
  const tmp = path.join(ROOT, '.switchyard-dev', 'cache', 'sw072', 'unit-' + crypto.randomBytes(4).toString('hex'));
  after(() => { fs.rmSync(tmp, { recursive: true, force: true }); });
  it('`debug prompt-input` under the reviewed overrides states read-only + approval never, and the sandbox log records "selection: disabled"', (t) => {
    if (!fs.existsSync(exe)) return t.skip('staged Codex build not present');
    const home = path.join(tmp, 'home'); const cwd = path.join(tmp, 'cwd'); fs.mkdirSync(home, { recursive: true }); fs.mkdirSync(cwd, { recursive: true });
    const out = execFileSync(exe, ['debug', 'prompt-input', '-c', 'approval_policy="never"', '-c', 'sandbox_mode="read-only"', 'x'], { cwd, env: { ...process.env, CODEX_HOME: home }, windowsHide: true, encoding: 'utf8', timeout: 60000, maxBuffer: 16 * 1024 * 1024 });
    assert.match(out, /`sandbox_mode` is `read-only`/);
    assert.match(out, /Approval policy is currently never/);
    const logDir = path.join(home, '.sandbox'); const log = fs.readdirSync(logDir).map((f) => fs.readFileSync(path.join(logDir, f), 'utf8')).join('\n');
    assert.match(log, /Windows sandbox selection: disabled/);
    assert.equal(fs.existsSync(path.join(home, 'config.toml')), false); assert.equal(fs.existsSync(path.join(home, 'rules')), false); // no policy files created or needed
  });
});
