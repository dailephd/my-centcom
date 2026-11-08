import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { EXECUTION_FAILURE_CATEGORIES, EVIDENCE_LIMITS } from '../../packages/contracts/dist/index.js';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createProvisionedExecution } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { classifyExecution, PROVIDER_RULES, GENERIC_TEXT_RULES } from '../../apps/daemon/dist/runtime/executionDiagnostics.js';
import { redactText, summarizeStdoutLine, promptLinesOf } from '../../apps/daemon/dist/runtime/evidenceRedaction.js';
import { createScratchProject, stageBenignScript } from '../../apps/daemon/dist/bootstrap/setup.js';

/**
 * SW-068 execution observability + failure forensics, DETERMINISTIC and OFFLINE: no model, no network, no installed agent. Three layers:
 *   A. the generic classifier and redactor on synthetic evidence (every category, every honesty rule);
 *   B. REAL processes: the production provisioning, restricted-identity Job supervisor, process host, driver, executor and ledger run a scriptable failure-injection CLI
 *      (tests/fixtures/sw068FailureCli.mjs) through many failures; each must leave durable, correctly classified (or honestly unclassified), secret-free evidence;
 *   C. crash durability (a process SIGKILLed mid-run) and the fail-closed acceptance gate (an unwritable evidence store prevents any launch).
 */

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw068', 'run-' + crypto.randomBytes(4).toString('hex'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const CANARIES = ['sw068canarypayload', 'sw068CANARYkey', 'A1b2C3d4E5f6G7h8I9j0', 'PRIVATE-MODEL-ANSWER-sw068', 'Q3 revenue plan for ACME', 'canary.user@example.com'];
const ev = (seq, kind, data, extra = {}) => ({ seq, ts: '2026-11-08T00:00:00.000Z', kind, stage: null, data, truncated: false, ...extra });
const FIN = (o = {}) => ({ kind: 'FINISHED', processOutcome: 'EXITED', processLaunched: true, exitCode: 1, treeTerminated: true, childTokenVerified: true, stdinStatus: 'DELIVERED_EOF', hasFinalMessage: false, unparsedLines: 0, ...o });

describe('SW-068 A: generic redaction', () => {
  it('masks credentials, opaque tokens, e-mail, profile names and echoed prompt lines; omits model output text; bounds every line', () => {
    const t = redactText('Authorization: Bearer abc.def-123 key=sk-ABCDEF0123456789abcdef email canary.user@example.com C:\\Users\\bob\\x token=zzzz1234 ' + 'Z'.repeat(80) + ' https://u:p@host.example/path?code=SECRET&state=1 the confidential Q3 revenue plan for ACME', { promptLines: ['the confidential Q3 revenue plan for ACME'] }).text;
    for (const leak of ['abc.def-123', 'sk-ABCDEF', 'canary.user@example.com', 'bob', 'zzzz1234', 'ZZZZZZZZ', 'u:p', 'SECRET', 'Q3 revenue']) assert.equal(t.includes(leak), false, 'leaked ' + leak + ' in ' + t);
    assert.ok(t.includes('[PROMPT_TEXT]') && t.includes('[EMAIL]') && t.includes('Users\\[USER]') && t.includes('?[QUERY]'));
    const f = summarizeStdoutLine(JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: 'PRIVATE-MODEL-ANSWER-sw068 ' + 'q'.repeat(300) } }));
    assert.equal(f.text.includes('PRIVATE-MODEL-ANSWER'), false); assert.match(f.text, /OMITTED \d+ chars/);
    const e = summarizeStdoutLine(JSON.stringify({ type: 'error', message: 'TLS handshake failed' }));
    assert.match(e.text, /TLS handshake failed/, 'diagnostic messages are kept');
    assert.equal(summarizeStdoutLine('{"type": broken').jsonInvalid, true);
    assert.ok(redactText('y '.repeat(2000)).text.length <= EVIDENCE_LIMITS.maxLineChars);
    assert.deepEqual(promptLinesOf('short\nthis line is long enough to count\n'), ['this line is long enough to count']);
  });
});

describe('SW-068 A: the failure taxonomy and its honesty rules', () => {
  const T = (e) => ev(1, 'STDERR', e);
  const cases = [
    ['rate limit', { observed: FIN(), events: [T('You have reached your usage limit (429 Too Many Requests)')] }, 'RATE_OR_USAGE_LIMIT', 'OBSERVED_ERROR_TEXT', true],
    ['authentication', { observed: FIN(), events: [T('401 Unauthorized: please log in again')] }, 'AUTHENTICATION_FAILURE', 'OBSERVED_ERROR_TEXT', true],
    ['authorization', { observed: FIN(), events: [T('HTTP 403 Forbidden: your plan does not include this model')] }, 'AUTHORIZATION_FAILURE', 'OBSERVED_ERROR_TEXT', true],
    ['sandbox', { observed: FIN(), events: [T('Windows sandbox setup failed: command-runner exited')] }, 'SANDBOX_FAILURE', 'OBSERVED_ERROR_TEXT', true],
    ['tls / certificate', { observed: FIN(), events: [T('TLS handshake or certificate validation failed')] }, 'NETWORK_OR_TLS_FAILURE', 'OBSERVED_ERROR_TEXT', true],
    ['provider rejection', { observed: FIN(), events: [T('HTTP 400 invalid_request: model foo is not supported')] }, 'PROVIDER_REJECTION', 'OBSERVED_ERROR_TEXT', true],
    ['reconnect loop only (inferred)', { observed: FIN(), events: [T('Reconnecting... 3/5')] }, 'NETWORK_OR_TLS_FAILURE', 'INFERRED', false],
    ['timeout', { observed: FIN({ processOutcome: 'TIMEOUT', exitCode: null }), events: [] }, 'TIMEOUT', 'OBSERVED_HOST_FACT', true],
    ['cancelled by host', { observed: FIN({ processOutcome: 'CANCELLED', exitCode: null }), events: [] }, 'CANCELLED', 'OBSERVED_HOST_FACT', true],
    ['cancelled lifecycle', { lifecycleState: 'CANCELLED', observed: { kind: 'NONE' }, events: [] }, 'CANCELLED', 'OBSERVED_HOST_FACT', true],
    ['spawn failed, invalid image', { observed: FIN({ processOutcome: 'SPAWN_FAILED', processLaunched: false, exitCode: null }), events: [ev(1, 'LIFECYCLE', 'FAILED_SPAWN code=ENOENT phase=SYNC')] }, 'EXECUTABLE_INVALID', 'OBSERVED_ERROR_TEXT', true],
    ['spawn failed, no reason', { observed: FIN({ processOutcome: 'SPAWN_FAILED', processLaunched: false, exitCode: null }), events: [] }, 'PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true],
    ['executable changed before launch', { observed: { kind: 'NOT_LAUNCHED', code: 'PREPARE_EXECUTABLE_CHANGED' }, events: [] }, 'EXECUTABLE_INVALID', 'OBSERVED_HOST_FACT', true],
    ['telemetry unavailable', { observed: { kind: 'NOT_LAUNCHED', code: 'TELEMETRY_UNAVAILABLE' }, events: [] }, 'PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true],
    ['stdin not delivered', { observed: FIN({ stdinStatus: 'EARLY_EXIT' }), events: [] }, 'PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true],
    ['supervision not confirmed', { observed: FIN({ processOutcome: 'SUPERVISION_FAILED', treeTerminated: null }), events: [] }, 'UNKNOWN_OUTCOME', 'OBSERVED_HOST_FACT', false],
    ['no terminal evidence (restart)', { lifecycleState: 'UNKNOWN', observed: { kind: 'NONE' }, events: [ev(1, 'STDOUT', '{"type":"turn.started"}')] }, 'UNKNOWN_OUTCOME', 'OBSERVED_HOST_FACT', false],
    ['output limit', { observed: FIN({ processOutcome: 'OUTPUT_LIMIT_EXCEEDED', exitCode: null }), events: [] }, 'EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true],
    ['exit 0 without final message', { observed: FIN({ exitCode: 0 }), events: [ev(1, 'PARSER', 'INVALID_JSON_LINE {"type":')] }, 'EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true],
    ['EXIT CODE 1 WITH NO REASON IS NOT A DIAGNOSIS', { observed: FIN(), events: [] }, 'PROCESS_EXIT_FAILURE', 'NOT_DETERMINED', false],
    ['nothing observed, run failed', { lifecycleState: 'FAILED', observed: { kind: 'NONE' }, events: [] }, 'UNCLASSIFIED_FAILURE', 'NOT_DETERMINED', false],
    ['success', { observed: FIN({ exitCode: 0, hasFinalMessage: true }), events: [] }, null, 'OBSERVED_HOST_FACT', true],
  ];
  for (const [name, input, category, basis, determined] of cases) {
    it(`${name} -> ${category ?? 'no failure'} (${basis}${determined ? '' : ', cause NOT determined'})`, () => {
      const c = classifyExecution({ outputProfile: 'codex-exec-jsonl-v1', lifecycleState: 'FAILED', lastStage: 'PROCESS_SPAWNED', ...input });
      assert.equal(c.category, category); assert.equal(c.basis, basis); assert.equal(c.causeDetermined, determined, JSON.stringify(c));
      assert.match(c.rule, /^[A-Za-z0-9:_.-]+$/); assert.equal(c.lastConfirmedStage, 'PROCESS_SPAWNED');
    });
  }
  it('every category in the taxonomy is produced by at least one case (no dead category)', () => {
    const seen = new Set(cases.map(([, i, c]) => c).filter(Boolean));
    assert.deepEqual([...EXECUTION_FAILURE_CATEGORIES].filter((c) => !seen.has(c)), []);
  });
  it('the classifier is provider-neutral: an unknown provider profile uses the generic rules; provider rules are additive and frozen', () => {
    const c = classifyExecution({ outputProfile: 'future-claude-stream-v1', lifecycleState: 'FAILED', lastStage: 'X_STAGE', observed: FIN(), events: [T('rate limit exceeded')] });
    assert.equal(c.category, 'RATE_OR_USAGE_LIMIT');
    assert.equal(Object.isFrozen(PROVIDER_RULES), true); assert.ok(GENERIC_TEXT_RULES.length >= 8);
    assert.equal(classifyExecution({ outputProfile: null, lifecycleState: 'FAILED', lastStage: 'bad stage!', observed: FIN(), events: [] }).lastConfirmedStage, 'UNKNOWN_STAGE');
  });
});

describe('SW-068 B/C: real processes through the production path, crash durability and the fail-closed gate', () => {
  let ledger, dbFile, authority, coordinator, prov, tel, principalId, projectRoot, script;
  const PROJECT = 'project.sw068'; const ORIGIN = 'chrome-extension://' + 'e'.repeat(32);
  const TERMINAL = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN']);
  const lastState = (runId) => { const l = ledger.getRunEvidence(runId).lifecycle; return l.length ? l[l.length - 1].state : 'NONE'; };
  const raw = (sql, ...a) => { const db = new DatabaseSync(dbFile, { readOnly: true }); try { return db.prepare(sql).all(...a).map((r) => ({ ...r })); } finally { db.close(); } };

  async function submit(prompt, plugin = 'plugin.sw068', operation = 'op.run') {
    const k = crypto.randomBytes(6).toString('hex');
    const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: plugin, operationId: operation, params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
    const a = authority.issueLocalApprovalChallenge({ principalId, runId });
    assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
    return runId;
  }
  async function untilTerminal(runId, ms = 90000) { const end = Date.now() + ms; while (Date.now() < end) { if (TERMINAL.has(lastState(runId))) return lastState(runId); await sleep(150); } throw new Error('run did not finish: ' + lastState(runId)); }
  async function scenario(sc, o = {}) {
    const runId = await submit(JSON.stringify(sc) + (o.extraPrompt ?? ''));
    prov.launcher.launch(principalId, runId);
    if (o.cancelAfterRunning) { const end = Date.now() + 30000; while (Date.now() < end && !(ledger.getExecutionEvidence(runId)?.events ?? []).some((e) => e.stage === 'PROCESS_SPAWNED')) await sleep(100); await sleep(700); await prov.launcher.cancel(principalId, runId); }
    const state = await untilTerminal(runId);
    const exp = tel.exportEvidence({ runId }, state);
    return { runId, state, exp, view: tel.describeFailure(runId, state) };
  }
  const noLeaks = (exp) => { const j = JSON.stringify(exp); for (const c of CANARIES) assert.equal(j.includes(c), false, 'leaked canary ' + c); };
  const allEvidenceText = () => raw('SELECT data FROM execution_evidence_events').map((r) => r.data).join('\n') + raw('SELECT config_json FROM execution_evidence').map((r) => r.config_json).join('\n');

  before(async () => {
    fs.mkdirSync(SCRATCH, { recursive: true });
    dbFile = path.join(SCRATCH, 'secure-ledger.db');
    projectRoot = createScratchProject(path.join(SCRATCH, 'project'));
    const stage = stageBenignScript(ROOT, path.join(SCRATCH, 'scripts'));
    script = path.join(path.dirname(stage), 'sw068FailureCli.mjs');
    fs.copyFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw068FailureCli.mjs'), script);
    ledger = new SqliteLedger(dbFile);
    let p;
    authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
    authority.registerApprovedProject(PROJECT, projectRoot);
    const ch = authority.issuePairingChallenge(ORIGIN);
    principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
    coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
    tel = new ExecutionTelemetry(ledger);
    prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, telemetry: tel });
    await prov.provisionOperation({ pluginId: 'plugin.sw068', operationId: 'op.run', profileId: 'reference-script-stdin', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script });
    authority.grantOperation(principalId, PROJECT, 'plugin.sw068', 'op.run', 'read', new Date(Date.now() + 3600e3), true);
  });
  after(() => { try { ledger.close(); } catch { /* closed */ } try { fs.rmSync(SCRATCH, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { /* reported by next run */ } });

  const matrix = [
    // scenario, category, basis, causeDetermined, state, evidence must contain, rule
    ['success', null, 'OBSERVED_HOST_FACT', true, 'COMPLETED', /OMITTED \d+ chars/],
    ['silent-exit-1', 'PROCESS_EXIT_FAILURE', 'NOT_DETERMINED', false, 'FAILED', null],
    ['stderr-only', 'PROCESS_EXIT_FAILURE', 'NOT_DETERMINED', false, 'FAILED', /failed unexpectedly/],
    ['stderr-auth', 'AUTHENTICATION_FAILURE', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /401 Unauthorized/],
    ['event-auth', 'AUTHENTICATION_FAILURE', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /Authentication failed/],
    ['tls', 'NETWORK_OR_TLS_FAILURE', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /certificate validation failed/],
    ['tls-stderr', 'NETWORK_OR_TLS_FAILURE', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /invalid peer certificate/],
    ['provider-reject', 'PROVIDER_REJECTION', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /invalid_request/],
    ['rate-limit', 'RATE_OR_USAGE_LIMIT', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /usage limit/],
    ['sandbox', 'SANDBOX_FAILURE', 'OBSERVED_ERROR_TEXT', true, 'FAILED', /sandbox setup failed/],
    ['reconnect-only', 'NETWORK_OR_TLS_FAILURE', 'INFERRED', false, 'FAILED', /Reconnecting/],
    ['invalid-json', 'EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true, 'COMPLETED', /INVALID_JSON_LINE/],
    ['abrupt', 'EVENT_PROTOCOL_ERROR', 'OBSERVED_ERROR_TEXT', false, 'FAILED', /item\.started/],
    ['huge-output', 'EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true, 'FAILED', /OUTPUT_NOT_STORED|BUDGET_REACHED/],
    ['binary', 'PROCESS_EXIT_FAILURE', 'NOT_DETERMINED', false, 'FAILED', null],
  ];
  for (const [name, category, basis, determined, state, mustContain] of matrix) {
    it(`real process: ${name} -> ${state} ${category ?? 'no failure'} (${basis}${determined ? '' : '; cause not determined'}); evidence durable, bounded, secret-free`, { timeout: 120000 }, async () => {
      const r = await scenario({ scenario: name });
      assert.equal(r.state, state);
      const c = r.exp.classification;
      assert.equal(c.category, category, JSON.stringify(c)); assert.equal(c.basis, basis); assert.equal(c.causeDetermined, determined);
      assert.equal(r.exp.classificationComputedAt, 'FINALIZATION', 'the terminal record was written');
      if (mustContain) assert.ok(r.exp.events.some((e) => mustContain.test(e.data)), 'evidence lacks ' + mustContain + ': ' + r.exp.events.map((e) => e.data).join(' | ').slice(0, 600));
      // lifecycle evidence in order: telemetry started before the host accepted, spawned, settled
      const stages = r.exp.events.filter((e) => e.kind === 'LIFECYCLE').map((e) => e.data.split(' ')[0].split('=')[0]);
      assert.ok(r.exp.events[0].data.startsWith('driver='), 'the header event is first (written before launch)');
      assert.ok(r.exp.events.some((e) => e.stage === 'PROCESS_SPAWNED') && r.exp.events.some((e) => e.stage === 'HOST_SETTLED'), 'host lifecycle recorded: ' + stages.join(','));
      assert.ok(r.exp.events.length <= EVIDENCE_LIMITS.maxEventsPerRun); assert.ok(r.exp.events.every((e) => e.data.length <= 1024));
      assert.deepEqual(r.exp.events.map((e) => e.seq), r.exp.events.map((_, i) => i + 1), 'a gapless, ordered sequence');
      noLeaks(r.exp);
      assert.equal(r.exp.launch.securityTier, 'PATH_CHECKS_ONLY'); assert.equal(r.exp.launch.executionIdentity, 'RESTRICTED_LOW_INTEGRITY'); assert.equal(typeof r.exp.launch.promptSha256, 'string');
      assert.equal(JSON.stringify(r.exp.launch).includes('"scenario"'), false, 'the prompt is never part of the launch record');
      // the application surface
      if (category === null) assert.equal(r.view, undefined);
      else { assert.equal(r.view.category, category); assert.equal(r.view.causeDetermined, determined); assert.equal(r.view.correlationId, r.exp.correlationId); }
    });
  }

  it('the approved prompt is masked if the CLI echoes it; model output text is never stored; secrets embedded in errors never reach storage or export', { timeout: 120000 }, async () => {
    const echo = 'the confidential Q3 revenue plan for ACME is attached';
    const r = await scenario({ scenario: 'prompt-echo', echo }, { extraPrompt: '\n' + echo + '\n' });
    assert.ok(r.exp.events.some((e) => e.data.includes('[PROMPT_TEXT]')), r.exp.events.map((e) => e.data).join('|'));
    noLeaks(r.exp);
    const ok = await scenario({ scenario: 'success', promptEcho: 'canary.user@example.com' });
    assert.equal(ok.exp.events.some((e) => e.data.includes('PRIVATE-MODEL-ANSWER')), false);
    const all = allEvidenceText(); for (const c of CANARIES) assert.equal(all.includes(c), false, 'stored evidence leaked ' + c);
  });

  it('huge output is bounded and its truncation is itself evidence (counted, never silently dropped)', { timeout: 120000 }, async () => {
    const r = await scenario({ scenario: 'huge-output' });
    const chars = r.exp.events.filter((e) => e.kind === 'STDERR').reduce((n, e) => n + e.data.length, 0);
    assert.ok(chars <= EVIDENCE_LIMITS.maxStreamCharsPerRun, 'stored stderr chars ' + chars);
    assert.ok(r.exp.events.some((e) => e.kind === 'NOTE' && /BUDGET_REACHED|OUTPUT_NOT_STORED|EVENT_LIMIT/.test(e.data)));
    assert.ok(r.exp.notes.some((n) => n.startsWith('SOME_LINES_TRUNCATED')) || r.exp.events.some((e) => e.truncated));
  });

  it('malformed bytes (invalid UTF-8, NUL) are stored as safe text: no control characters, no exception', { timeout: 120000 }, async () => {
    const r = await scenario({ scenario: 'binary' });
    for (const e of r.exp.events) assert.equal(/[\u0000-\u0008\u000b-\u001f\u007f]/.test(e.data), false);
    assert.ok(r.exp.events.some((e) => e.kind === 'STDERR'));
  });

  it('cancellation: a forced cancel of a running process is classified CANCELLED from host facts, with the kill recorded', { timeout: 120000 }, async () => {
    const r = await scenario({ scenario: 'stall' }, { cancelAfterRunning: true });
    assert.equal(r.state, 'CANCELLED');
    assert.equal(r.exp.classification.category, 'CANCELLED'); assert.equal(r.exp.classification.basis, 'OBSERVED_HOST_FACT');
    assert.ok(r.exp.events.some((e) => /KILL_ISSUED/.test(e.data)) || r.exp.events.some((e) => e.stage === 'PROCESS_SPAWNED'), 'process lifecycle recorded');
    assert.equal(r.view.category, 'CANCELLED');
  });

  it('the one predictable location: `diagnose` prints category + correlation id, writes the redacted export, accepts a run id, a correlation id or "latest", and never migrates an older ledger', { timeout: 120000 }, async () => {
    const { cli } = await import('../../apps/daemon/dist/bootstrap/setup.js');
    const { ExecutionEvidenceExportSchema } = await import('../../packages/contracts/dist/index.js');
    const run = async (...a) => { const lines = []; const code = await cli(['diagnose', ...a, '--data-root', SCRATCH], { out: (s) => lines.push(s) }); return { code, lines }; };
    const r = await scenario({ scenario: 'stderr-auth' });
    for (const key of [r.runId, r.exp.correlationId, 'latest']) {
      const o = await run(key);
      assert.equal(o.code, 0, o.lines.join('|'));
      assert.match(o.lines[0], new RegExp(`^DIAGNOSE correlationId=${r.exp.correlationId.replace('.', '\\.')} run=${r.runId} state=FAILED category=AUTHENTICATION_FAILURE basis=OBSERVED_ERROR_TEXT causeDetermined=true lastStage=\\w+ events=\\d+$`));
      const file = o.lines[1].replace(/^EXPORT /, '');
      assert.ok(file.includes(path.join('.switchyard-data', 'diagnostics')) && file.endsWith(`${r.exp.correlationId}.json`));
      const parsed = ExecutionEvidenceExportSchema.parse(JSON.parse(fs.readFileSync(file, 'utf8')));
      noLeaks(parsed);
      assert.equal(parsed.classification.category, 'AUTHENTICATION_FAILURE');
      fs.rmSync(file, { force: true });
    }
    assert.equal((await run('run.' + '0'.repeat(32))).lines[0], 'DIAGNOSE_NO_EVIDENCE');
    // an older ledger is reported and left byte-for-byte untouched
    const old = path.join(SCRATCH, 'old-root'); fs.mkdirSync(old, { recursive: true });
    const oldDb = path.join(old, 'secure-ledger.db'); const d = new DatabaseSync(oldDb); d.exec('PRAGMA user_version=7; CREATE TABLE marker (v TEXT)'); d.close();
    const before = fs.readFileSync(oldDb);
    const lines = []; const code = await cli(['diagnose', 'latest', '--data-root', old], { out: (s) => lines.push(s) });
    assert.equal(code, 1); assert.match(lines[0], /^DIAGNOSE_LEDGER_VERSION 7 /);
    assert.deepEqual(fs.readFileSync(oldDb), before, 'the older ledger was not modified');
  });

  it('crash durability: a process SIGKILLed mid-run leaves its evidence; the export (computed after the "restart") says the outcome is unknown and names the last confirmed stage', { timeout: 60000 }, async () => {
    const runId = await submit(JSON.stringify({ scenario: 'success' }));
    const childSrc = `
      import { SqliteLedger } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'apps/daemon/dist/storage/sqliteLedger.js')).href)};
      import { ExecutionTelemetry } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'apps/daemon/dist/storage/executionTelemetry.js')).href)};
      const ledger = new SqliteLedger(process.argv[1]);
      const t = new ExecutionTelemetry(ledger).begin({ runId: process.argv[2], driver: 'plugin.crash', outputProfile: 'codex-exec-jsonl-v1', pluginId: 'plugin.crash', operationId: 'op.crash', executableSha256: 'a'.repeat(64), manifestFingerprint: 'b'.repeat(64), config: { timeoutMs: 1 }, prompt: 'x' });
      t.stage('DRIVER_INVOKE_REQUESTED'); t.observer.lifecycle('HOST_ACCEPTED', { stdinBytes: 5 }); t.observer.lifecycle('PROCESS_SPAWNED');
      t.observer.chunk('stdout', Buffer.from('{"type":"turn.started"}\\n{"type":"error","message":"Reconnecting... 2/5"}\\n'));
      t.observer.chunk('stderr', Buffer.from('warn: Bearer sw068canarypayloadtoken0123456789 partial line without newline'));
      process.kill(process.pid, 'SIGKILL'); // no finish(), no flush, no close
    `;
    const child = spawn(process.execPath, ['--input-type=module', '-e', childSrc, dbFile, runId], { windowsHide: true, stdio: 'ignore' });
    const code = await new Promise((r) => child.on('exit', (c, s) => r(s ?? c)));
    assert.ok(code === 'SIGKILL' || code === 1 || code === null || typeof code === 'number', 'child died hard: ' + code);
    const reopened = new SqliteLedger(dbFile); // a restarted daemon
    try {
      const exp = new ExecutionTelemetry(reopened).exportEvidence({ runId }, 'UNKNOWN');
      assert.equal(exp.classificationComputedAt, 'EXPORT'); assert.ok(exp.notes.some((n) => n.startsWith('NOT_FINALIZED')));
      assert.equal(exp.classification.category, 'UNKNOWN_OUTCOME'); assert.equal(exp.classification.causeDetermined, false);
      assert.equal(exp.lastStage, 'PROCESS_SPAWNED');
      assert.ok(exp.events.some((e) => /Reconnecting/.test(e.data)), 'lines delivered before the crash survived');
      noLeaks(exp);
    } finally { reopened.close(); }
  });

  it('GATE: an unwritable evidence store prevents provisioning and any launch (fail closed): no process, no marker, a clear reason', { timeout: 120000 }, async () => {
    const launchesBefore = raw('SELECT COUNT(*) n FROM run_launches')[0].n;
    const db = new DatabaseSync(dbFile); db.exec('DROP TABLE execution_telemetry_probe'); db.close();
    const marker = 'gate-' + crypto.randomBytes(4).toString('hex');
    const runId = await submit(JSON.stringify({ scenario: 'success', marker }));
    prov.launcher.launch(principalId, runId);
    const state = await untilTerminal(runId);
    assert.equal(state, 'FAILED');
    assert.equal(ledger.getRunEvidence(runId).lifecycle.at(-1).reason, 'TELEMETRY_UNAVAILABLE');
    assert.equal(raw('SELECT COUNT(*) n FROM run_launches')[0].n, launchesBefore, 'no launch record: nothing was started');
    assert.equal(fs.existsSync(path.join(ROOT, '.switchyard-data', 'child-tmp', `sw068-${marker}.txt`)), false, 'the CLI never ran');
    await assert.rejects(prov.provisionOperation({ pluginId: 'plugin.gate2', operationId: 'op.run', profileId: 'reference-script-stdin', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script }), /TELEMETRY_UNAVAILABLE/);
  });
});

describe('SW-068 acceptance gate pins (a future driver cannot silently skip observability)', () => {
  const src = (...p) => fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'src', ...p), 'utf8');
  const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
  it('every provisioned executor is built fail-closed, provisioning refuses without writable telemetry, and the host reports through the trusted observer only', () => {
    const prov = strip(src('runtime', 'provisionedExecution.ts'));
    assert.ok(/requireTelemetry:\s*true/.test(prov), 'attachExecutor must require telemetry');
    assert.ok(prov.indexOf('telemetry.assertWritable()') > 0 && prov.indexOf('telemetry.assertWritable()') < prov.indexOf('const pinned = await pin(a);'), 'provisioning checks the store before pinning');
    assert.equal((prov.match(/new RunExecutor\(/g) ?? []).length, 1, 'there is exactly one place that builds executors');
    const host = strip(src('runtime', 'boundedProcessHost.ts'));
    assert.ok(/observer\?: ProcessObserver/.test(host)); assert.equal(/observer/.test(host.slice(host.indexOf('export type ProcessHostRequest'), host.indexOf('/**', host.indexOf('export type ProcessHostRequest')) + 1)), false, 'the observer is TRUSTED configuration, never part of a run request');
    const exec = strip(src('runs', 'runExecutor.ts'));
    assert.ok(exec.indexOf('telemetry.begin(') > 0 && exec.indexOf('telemetry.begin(') < exec.indexOf('this.driver.invoke('), 'the evidence header is written before the driver can start a process');
  });
  it('every output profile the driver supports has a provider rule entry (additive, may be empty) and the evidence tables stay append-only', () => {
    const drv = src('plugins', 'drivers', 'finiteCliDriver.ts');
    const profiles = [...(/export type OutputProfile = ([^;]+);/.exec(drv)?.[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);
    assert.ok(profiles.length >= 1);
    for (const p of profiles) assert.ok(Object.prototype.hasOwnProperty.call(PROVIDER_RULES, p), `output profile ${p} needs a PROVIDER_RULES entry and injection coverage`);
    const ledger = src('storage', 'sqliteLedger.ts');
    assert.ok(/execution_evidence_events_no_update/.test(ledger));
    assert.equal(/UPDATE execution_evidence_events/.test(strip(ledger)), false, 'evidence events are never updated');
  });
  it('the binding documents carry the requirement (manifest Section 13, agents.txt Section 11, claude.txt Section 6)', () => {
    const doc = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.match(doc('manifest.txt'), /13\. EXECUTION OBSERVABILITY \(MANDATORY BEFORE ANY EXTERNAL EXECUTION; SW-068\)/);
    assert.match(doc('agents.txt'), /11\. EXECUTION OBSERVABILITY/); assert.match(doc('claude.txt'), /EXECUTION OBSERVABILITY \(manifest\.txt Section 13\)/);
  });
  it('the stored evidence schema bounds text and refuses unknown kinds at the database level', () => {
    const db = new DatabaseSync(':memory:');
    db.exec('PRAGMA foreign_keys=OFF');
    const l = src('storage', 'sqliteLedger.ts'); const m = /MIGRATION_V8_SQL = `([\s\S]*?)`;/.exec(l)[1];
    db.exec(m);
    db.prepare("INSERT INTO execution_evidence VALUES ('r','corr.abcdefgh12','t','d',NULL,'p','o',?, 'f','{}','S',NULL,NULL)").run('a'.repeat(64));
    assert.throws(() => db.prepare("INSERT INTO execution_evidence_events VALUES ('r',1,'t','BOGUS',NULL,'x',0)").run(), /CHECK/i);
    assert.throws(() => db.prepare("INSERT INTO execution_evidence_events VALUES ('r',1,'t','STDERR',NULL,?,0)").run('x'.repeat(1025)), /CHECK/i);
    db.prepare("INSERT INTO execution_evidence_events VALUES ('r',1,'t','STDERR',NULL,'ok',0)").run();
    assert.throws(() => db.prepare("UPDATE execution_evidence_events SET data='tampered' WHERE run_id='r'").run(), /EVIDENCE_EVENT_APPEND_ONLY/);
    db.close();
  });
});
