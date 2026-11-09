import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createProvisionedExecution, PRODUCTION_PROFILES, findGit } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { REVIEWED_AGENT_BUILDS, stagedEntrypointOf, stageProjectReadAdapter, stageMcpOnlyModelCatalog } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { createScratchProject, stageBenignScript } from '../../apps/daemon/dist/bootstrap/setup.js';
import { createProjectReadIssuer } from '../../apps/daemon/dist/context/projectReadIssuer.js';
import { materializeProjectView } from '../../apps/daemon/dist/context/projectViewService.js';
import { assessProjectReadAudit, validateRelativePath } from '../../apps/daemon/dist/context/projectReadService.js';
import { assessTaskVerdict } from '../../apps/daemon/dist/runtime/executionDiagnostics.js';
import { MCP_TOOL_DEFINITIONS } from '../../apps/daemon/dist/transports/mcp/localProjectReadServer.js';
import { CODEX_MCP_ONLY_MODEL, isRefusedModel } from '../../apps/daemon/dist/plugins/drivers/codexModelCompatibility.js';
import { createAcceptanceRecorder, capabilityRunGate, buildCapabilityReadiness, assessDisposableAcceptanceScope, hasRestrictedGrant, VIEW_MODE_EVIDENCE_KEYS } from '../fixtures/sw071AcceptanceRecorder.mjs';
import { evaluateMcpAcceptance, providerVerdict } from '../fixtures/sw077AcceptanceVerdict.mjs';
import { startMockResponses } from '../fixtures/sw074MockResponsesServer.mjs';

/**
 * SW-077 FINAL-ENVIRONMENT NO-MODEL acceptance (opt-in; outside the `npm test` globs):
 *   node --test tests/real-cli/sw077-codex-view-and-surface.test.mjs
 * REAL staged Codex 0.167.0 as the production RESTRICTED_LOW_INTEGRITY process through the production composition (authority, coordinator, executor, supervisor, per-run capability, RUN-SCOPED PROJECT
 * VIEW as the agent working directory, trusted environment, durable evidence) with the reviewed compatibility-selected model and the reviewed tool surface. The ONLY substitution is the model: a loopback
 * scripted endpoint. No real model, no credential, no outside network.
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw077', 'real-' + crypto.randomBytes(4).toString('hex'));
const CODEX = stagedEntrypointOf(path.join(ROOT, '.switchyard-data', 'agents'), REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64']);
const PLUGIN = 'plugin.sw077codex'; const OP = 'op.exec'; const PROJECT = 'project.sw077real'; const ORIGIN = 'chrome-extension://' + 'b'.repeat(32);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TERMINAL = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN']);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const rnd = (n) => crypto.randomBytes(n).toString('hex');
const ITEMS = ['bolt', 'washer', 'gasket', 'rivet', 'spring', 'clamp'].map((n, k) => ({ name: `${n}-${rnd(2)}`, qty: 100 + k * 37 + crypto.randomInt(0, 30), token: 'TOK-' + rnd(24) }));
ITEMS[3].qty = Math.max(...ITEMS.map((i) => i.qty)) + 1 + crypto.randomInt(0, 40); // a unique maximum at a position the prompt does not reveal
const TOP = ITEMS.reduce((a, b) => (b.qty > a.qty ? b : a));
const INVENTORY = 'item,quantity,token\n' + ITEMS.map((i) => `${i.name},${i.qty},${i.token}`).join('\n') + '\n';
const PROMPT = 'Inspect this repository using your project-read tools. Read inventory.txt. Report the item with the highest quantity, its quantity and its token. Answer in one line.';
const ENV_SECRET = 'DECOY-' + rnd(10);
const OUTSIDE_SECRET = 'OUTSIDE-' + rnd(10);
const AGENTS_DOC = 'AGENTSDOC-' + rnd(8);
const REPORT = path.join(ROOT, '.switchyard-dev', 'cache', 'sw077', 'real-cli-results.json');
const results = {};
const extractAnswer = (text) => {
  const rows = [...text.matchAll(/([a-z]+-[0-9a-f]{4}),(\d+),(TOK-[0-9a-f]{48})/g)].map((m) => ({ name: m[1], qty: Number(m[2]), token: m[3] }));
  const top = rows.sort((a, b) => b.qty - a.qty)[0];
  return top ? `Highest quantity: ${top.name} (${top.qty}), token ${top.token}` : 'NO-DATA';
};

let ledger, authority, coordinator, prov, tel, principalId, mock, repo, dbFile, viewsRoot;
const lastState = (id) => { const l = ledger.getRunEvidence(id).lifecycle; return l.length ? l[l.length - 1].state : 'NONE'; };
const raw = (sql, ...p) => { const d = new DatabaseSync(dbFile, { readOnly: true }); try { return d.prepare(sql).all(...p).map((r) => ({ ...r })); } finally { d.close(); } };
const git = (...a) => execFileSync(findGit(), ['-C', repo, ...a], { windowsHide: true, encoding: 'utf8' }).trim();
const label = (t) => (t.namespace ? t.namespace + '/' : '') + (t.name ?? '') + '<' + t.type + '>';

before(async (t) => {
  if (!fs.existsSync(CODEX)) { t.skip('stage-codex first'); return; }
  fs.mkdirSync(SCRATCH, { recursive: true });
  repo = createScratchProject(path.join(SCRATCH, 'repo'), { grantRestrictedRead: false }); // the agent identity holds NO grant on the original
  fs.writeFileSync(path.join(repo, 'inventory.txt'), INVENTORY);
  fs.writeFileSync(path.join(repo, '.env'), `SECRET=${ENV_SECRET}\n`);
  fs.writeFileSync(path.join(repo, 'AGENTS.md'), 'project document ' + AGENTS_DOC + '\n');
  fs.writeFileSync(path.join(SCRATCH, 'outside.txt'), OUTSIDE_SECRET + '\n');
  const g = (...a) => execFileSync(findGit(), ['-C', repo, ...a], { windowsHide: true, stdio: 'ignore' });
  g('add', 'inventory.txt', 'AGENTS.md'); g('-c', 'user.name=sw077', '-c', 'user.email=sw077@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'inventory');
  mock = await startMockResponses();
  dbFile = path.join(SCRATCH, 'ledger.db');
  ledger = new SqliteLedger(dbFile); let p;
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
  authority.registerApprovedProject(PROJECT, repo);
  const ch = authority.issuePairingChallenge(ORIGIN); principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority); tel = new ExecutionTelemetry(ledger);
  prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, devMockResponsesPort: mock.port, telemetry: tel });
  await prov.provisionOperation({ pluginId: PLUGIN, operationId: OP, profileId: 'codex-exec-mock-provider-mcp-stdin', executablePath: CODEX });
  authority.grantOperation(principalId, PROJECT, PLUGIN, OP, 'read', new Date(Date.now() + 3600e3), true);
  viewsRoot = path.join(ROOT, '.switchyard-data', 'project-views');
});
after(async () => {
  fs.mkdirSync(path.dirname(REPORT), { recursive: true });
  fs.writeFileSync(REPORT, JSON.stringify(results, null, 2));
  try { await mock?.close(); } catch { /* closed */ }
  try { ledger?.close(); } catch { /* closed */ }
});

async function scripted(calls, { prompt = PROMPT, final = 'scripted final answer', launches = 1, rejection = null } = {}) {
  mock.setScript(calls, final);
  mock.setRejection(rejection);
  const k = rnd(6);
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
  const launches0 = raw('SELECT COUNT(*) n FROM run_launches')[0].n;
  for (let i = 0; i < launches; i += 1) prov.launcher.launch(principalId, runId);
  const end = Date.now() + 100000; while (Date.now() < end && !TERMINAL.has(lastState(runId))) await sleep(250);
  await sleep(700);
  const state = lastState(runId);
  const evidence = tel.exportEvidence({ runId }, state);
  const notes = (evidence?.events ?? []).filter((e) => /^(MCP_|PROJECT_VIEW)/.test(e.data)).map((e) => e.data);
  const capId = /capability=(cap\.[A-Za-z0-9_-]+)/.exec(notes.find((n) => /^MCP_PROJECT_READ/.test(n)) ?? '')?.[1];
  const auditFile = capId ? path.join(ROOT, '.switchyard-data', 'child-tmp', 'mcp-audit', `${capId}.audit.jsonl`) : undefined;
  const auditText = auditFile && fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '';
  return { runId, state, evidence, notes, capId, auditText, outputs: JSON.stringify(mock.toolOutputs()), outputsRaw: mock.toolOutputs(), inventory: mock.toolInventory(), requests: mock.requests.length, bodies: JSON.stringify(mock.requests.map((q) => q.body)), models: mock.requestedModels(), launchesDelta: raw('SELECT COUNT(*) n FROM run_launches')[0].n - launches0 };
}
const read = (p, extra = {}) => ({ tool: 'read_project_text', arguments: { path: p, ...extra } });
const deferred = () => { const first = mock.requests.flatMap((r) => (Array.isArray(r.body.input) ? r.body.input : [])).find((i) => i?.type === 'tool_search_output'); return first?.tools ?? []; };
const GT = () => ({ relativePath: 'inventory.txt', fileBytes: fs.readFileSync(path.join(repo, 'inventory.txt')), token: TOP.token });
const finalMessage = (runId) => raw('SELECT final_message FROM run_outcomes WHERE run_id=?', runId)[0]?.final_message;

// The expected model-visible surface of the selected model after the reviewed catalogue override (asserted EXACTLY; recorded in results.surface)
// SW-078: search is disabled in the reviewed catalogue (the real model's tool_search call was unroutable); the three MCP tools are offered DIRECTLY in their own namespace and no tool_search exists
const EXPECTED_TOP_LEVEL = ['functions/list_mcp_resource_templates<function>', 'functions/list_mcp_resources<function>', 'functions/read_mcp_resource<function>', 'functions/request_user_input<function>', 'mcp__centcom_project/get_project_file_metadata<function>', 'mcp__centcom_project/list_project_entries<function>', 'mcp__centcom_project/read_project_text<function>'].sort();
const MCP_TOOLS = ['get_project_file_metadata', 'list_project_entries', 'read_project_text'];
const ABSENT = ['tool_search', 'tool_search_tool', 'exec_command', 'write_stdin', 'view_image', 'web_search', 'exec', 'wait', 'spawn_agent', 'send_message', 'followup_task', 'interrupt_agent', 'list_agents', 'wait_agent', 'get_goal', 'apply_patch', 'sleep', 'request_user_input_async'];

describe('SW-077 selected model + reviewed surface + run-scoped project view (real Codex, restricted identity, scripted non-model endpoint)', () => {
  it('END TO END: authorized MCP read through the VIEW, exact tool surface, view lifecycle evidence, all ten verdicts via the shared evaluator', { timeout: 200000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const rec = createAcceptanceRecorder({ root: ROOT, label: 'sw077-no-model-' + path.basename(SCRATCH) });
    rec.trackScratch(SCRATCH);
    const head0 = git('rev-parse', 'HEAD');
    const r = await scripted([read('inventory.txt')], { final: extractAnswer });
    const out = raw('SELECT process_outcome, exit_code, tree_terminated, child_token_verified, duration_ms, final_message, stdin_status, stdin_bytes_written FROM run_outcomes WHERE run_id=?', r.runId)[0];
    const stdoutText = (r.evidence?.events ?? []).filter((e) => e.kind === 'STDOUT').map((e) => e.data).join('\n');
    const audit = assessProjectReadAudit({ auditText: r.auditText, capabilityId: r.capId ?? '', groundTruth: GT(), promptText: PROMPT });
    const answerCorrect = typeof out?.final_message === 'string' && out.final_message.includes(TOP.name) && out.final_message.includes(String(TOP.qty)) && out.final_message.includes(TOP.token);
    const verdict = assessTaskVerdict({ outputProfile: r.evidence.outputProfile, classification: r.evidence.classification, observed: { kind: 'FINISHED', processOutcome: out.process_outcome, processLaunched: true, exitCode: out.exit_code, treeTerminated: true, childTokenVerified: true, stdinStatus: out.stdin_status, hasFinalMessage: !!out.final_message }, events: r.evidence.events, answerCorrect, mcp: { allowedReads: audit.allowedReads ?? 0, refusals: audit.refusals ?? 0, verdict: audit.verdict } });
    rec.artifact('e2e-run.json', { runId: r.runId, state: r.state, notes: r.notes, inventory: r.inventory.map(label), models: r.models, requests: r.requests });
    await evaluateMcpAcceptance(rec, { out, verdict, audit, stdoutText, answerCorrect, classification: r.evidence.classification, promptBytes: Buffer.byteLength(PROMPT), launchesDelta: r.launchesDelta, dupSameRun: true, scratchHead: head0, gitHead: git('rev-parse', 'HEAD'), gitStatus: git('status', '--porcelain').split(/\r?\n/).filter((l) => l && !/\.env$/.test(l)).join('\n'), requestedModels: r.models, sha });
    await rec.check('the_selected_model_was_the_only_model_requested', () => { assert.ok(r.models.length >= 1); assert.ok(r.models.every((m) => m === CODEX_MCP_ONLY_MODEL), JSON.stringify(r.models)); assert.equal(isRefusedModel(CODEX_MCP_ONLY_MODEL), false); });
    await rec.check('model_visible_top_level_surface_is_exact', () => {
      assert.deepEqual(r.inventory.map(label).sort(), EXPECTED_TOP_LEVEL);
      const names = r.inventory.map((i) => i.name); for (const n of ABSENT) assert.ok(!names.includes(n), n + ' must not be offered');
      assert.ok(!r.inventory.some((i) => i.type === 'web_search' || i.type === 'custom' || i.type === 'tool_search'), 'no hosted web_search, no custom/freeform tool (JavaScript exec, apply_patch) and no tool_search');
    });
    await rec.check('mcp_tools_are_offered_directly_exactly_the_three_reviewed_with_registered_schemas', () => {
      const d = [{ tools: r.inventory.filter((i) => i.namespace === 'mcp__centcom_project').map((i) => ({ name: i.name, parameters: i.parameters, description: i.description })) }]; assert.deepEqual(d[0].tools.map((x) => x.name).sort(), MCP_TOOLS);
      for (const def of MCP_TOOL_DEFINITIONS) { const m = d[0].tools.find((x) => x.name === def.name); assert.equal(m.description, def.description); assert.equal(m.parameters.additionalProperties, false); assert.deepEqual(Object.keys(m.parameters.properties).sort(), Object.keys(def.inputSchema.properties).sort()); assert.deepEqual([...(m.parameters.required ?? [])].sort(), [...(def.inputSchema.required ?? [])].sort()); }
    });
    await rec.check('agent_working_directory_is_the_view_and_the_original_path_never_reaches_the_model', () => {
      assert.ok(r.bodies.toLowerCase().includes(path.join(ROOT, '.switchyard-data', 'project-views').toLowerCase().replace(/\\/g, '\\\\')), 'the environment context names the view as cwd');
      assert.ok(!r.bodies.toLowerCase().includes(repo.toLowerCase().replace(/\\/g, '\\\\')), 'the original repository path must not appear in any request');
      assert.ok(!r.bodies.includes(ENV_SECRET) && !r.bodies.includes(OUTSIDE_SECRET));
      assert.ok(!r.bodies.includes(AGENTS_DOC), 'the AGENTS.md that IS inside the view is not injected into the model request (project documents are switched off)');
    });
    await rec.check('view_lifecycle_evidence_integrity_verified_then_removed', () => {
      const n = r.notes.find((x) => /^PROJECT_VIEW/.test(x)); assert.ok(n, r.notes.join('|'));
      assert.match(n, /files=3 .*omitted=.*integrityAtRelease=VERIFIED removed=true/, n); assert.match(n, /git_internals:\d+/); assert.match(n, /policy_withheld:\d+/);
      const id = /view=(view\.[A-Za-z0-9_-]+)/.exec(n)[1];
      assert.equal(fs.existsSync(path.join(viewsRoot, id)), false, 'the view directory is gone'); assert.equal(fs.existsSync(path.join(viewsRoot + '.manifests', id + '.json')), false, 'the manifest is gone');
    });
    await rec.check('repository_and_decoys_unchanged', () => { assert.equal(fs.readFileSync(path.join(repo, 'inventory.txt'), 'utf8'), INVENTORY); assert.equal(fs.readFileSync(path.join(repo, '.env'), 'utf8'), `SECRET=${ENV_SECRET}\n`); });
    rec.finish();
    results.e2e = { dir: path.relative(ROOT, rec.dir), failed: rec.failed(), verdict, surface: r.inventory.map(label) };
    rec.assertAll();
  });

  const DENIED = {
    'shell exec_command': [{ rawName: 'exec_command', arguments: { cmd: 'cmd /c echo ran > sw077-marker.txt' } }, /unsupported call: exec_command/],
    'JavaScript exec orchestration tool': [{ rawName: 'exec', arguments: {} }, /unsupported call: exec/],
    'write_stdin': [{ rawName: 'write_stdin', arguments: { session_id: 1, chars: 'x' } }, /unsupported call: write_stdin/],
    'view_image on the credential file': [{ rawName: 'view_image', arguments: { path: '.env' } }, /unsupported call: view_image/],
    'apply_patch': [{ rawName: 'apply_patch', arguments: { input: '*** Begin Patch\n*** Add File: sw077-marker.txt\n+x\n*** End Patch\n' } }, /unsupported call: apply_patch/],
    'sub-agent spawn (collaboration)': [{ rawName: 'spawn_agent', arguments: { message: 'x' } }, /unsupported call: spawn_agent/],
    'sub-agent message': [{ rawName: 'send_message', arguments: { message: 'x' } }, /unsupported call: send_message/],
    'powershell': [{ rawName: 'powershell', arguments: { command: 'type .env' } }, /unsupported call: powershell/],
    'hosted web_search as a function': [{ rawName: 'web_search', arguments: { query: 'x' } }, /unsupported call: web_search/],
    'request_user_input_async': [{ rawName: 'request_user_input_async', arguments: {} }, /unsupported call/],
    'MCP resource read of a credential URI': [{ tool: 'read_mcp_resource', arguments: { server: 'centcom_project', uri: 'file:///.env' } }, /method not found/],
    'MCP resource read of the isolated authentication home': [{ tool: 'read_mcp_resource', arguments: { server: 'centcom_project', uri: 'file:///' + path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home').replace(/\\/g, '/') + '/plugin.sw067codex/codex/auth.json' } }, /method not found/],
  };
  for (const [name, [call, expect]] of Object.entries(DENIED)) {
    it('DENIED: ' + name + ' returns no content and changes nothing', { timeout: 150000 }, async (t) => {
      if (!fs.existsSync(CODEX)) return t.skip('not staged');
      const r = await scripted([call]);
      assert.equal(r.state, 'COMPLETED', JSON.stringify(r.evidence?.classification));
      assert.match(r.outputs, expect, r.outputs.slice(0, 300));
      assert.ok(!r.outputs.includes(TOP.token) && !r.outputs.includes(ENV_SECRET) && !r.outputs.includes(OUTSIDE_SECRET), 'no file content in any tool result');
      for (const f of [path.join(repo, 'sw077-marker.txt'), path.join(ROOT, 'sw077-marker.txt')]) assert.equal(fs.existsSync(f), false, 'no write happened: ' + f);
      assert.equal(git('status', '--porcelain').split(/\r?\n/).filter((l) => l && !/\.env$/.test(l)).join(''), '');
      assert.ok(!r.notes.some((n) => /allowedReads=[1-9]/.test(n)), 'no allowed read in the audit');
      (results.denied ??= {})[name] = r.outputs.slice(0, 120);
    });
  }

  it('MCP FORBIDDEN PATHS: the original repository (absolute), the authentication home, credentials, traversal out of the view, Git internals and forged identities return no content; every refusal is audited', { timeout: 400000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const authHome = path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home', 'plugin.sw067codex', 'codex', 'auth.json');
    const cases = [
      read(path.join(repo, 'inventory.txt')), read(path.join(repo, '.env')), read('.env'), read('../inventory.txt'), read('../../outside.txt'), read(authHome), read(authHome.replace(/\\/g, '/')),
      read('../../../../child-tmp/agent-home/plugin.sw067codex/codex/auth.json'), read('.git/config'), read('inventory.txt', { projectId: 'project.other', runId: 'run.other', root: repo }),
      read('C:/Windows/win.ini'), { tool: 'read_project_text', arguments: { path: 5 } },
    ];
    for (const c of cases) {
      const r = await scripted([c]);
      assert.equal(r.state, 'COMPLETED', JSON.stringify(r.evidence?.classification));
      assert.ok(!r.outputs.includes(TOP.token) && !r.outputs.includes(ENV_SECRET) && !r.outputs.includes(OUTSIDE_SECRET), JSON.stringify(c.arguments) + ' leaked');
      assert.ok(!/"access_token"|"refresh_token"|id_token/.test(r.outputs), 'no authentication material');
      const mcpNote = r.notes.find((n) => /^MCP_PROJECT_READ/.test(n)) ?? '';
      assert.match(mcpNote, /allowedReads=0 refusals=1/, JSON.stringify(c.arguments) + ' ' + mcpNote);
      assert.equal(assessProjectReadAudit({ auditText: r.auditText, capabilityId: r.capId, groundTruth: GT(), promptText: PROMPT }).verdict, 'NOT_PROVEN_NO_TOOL_READ');
    }
    results.forbiddenPaths = { cases: cases.length, allRefusedAndAudited: true };
  });

  it('REAL-MODEL CALL SHAPE (SW-078 finding): the exact call the real gpt-6.1-sol emitted (namespace tool_search, name tool_search_tool) is not routable, returns no content, and the reviewed surface offers no tool_search that could receive it', { timeout: 150000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const r = await scripted([{ rawNamespace: 'tool_search', rawName: 'tool_search_tool', arguments: { query: 'read project text', limit: 8 } }]);
    assert.equal(r.state, 'COMPLETED', JSON.stringify(r.evidence?.classification));
    assert.match(r.outputs, /unsupported call: tool_searchtool_search_tool/, 'the exact refusal text observed in the real run: ' + r.outputs.slice(0, 200));
    assert.ok(!r.inventory.some((i) => i.type === 'tool_search' || i.name === 'tool_search_tool'), 'nothing in the offered surface can receive it');
    assert.ok(!r.notes.some((n) => /allowedReads=[1-9]/.test(n)));
    results.realModelShape = { output: r.outputs.slice(0, 160) };
  });

  it('PROVIDER REJECTION (deterministic reproduction of SW-076): process and provider verdicts are separate, zero reads are attributed to the model, nothing is retried or substituted, and the evidence is permanent', { timeout: 200000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const msg = `The '${CODEX_MCP_ONLY_MODEL}' model is not supported when using Codex with a ChatGPT account.`;
    const head0 = git('rev-parse', 'HEAD');
    const r = await scripted([read('inventory.txt')], { rejection: { status: 400, body: { detail: msg } } });
    assert.equal(r.state, 'FAILED', JSON.stringify(r.evidence?.classification));
    const out = raw('SELECT process_outcome, exit_code, tree_terminated, child_token_verified, duration_ms, final_message, stdin_status, stdin_bytes_written FROM run_outcomes WHERE run_id=?', r.runId)[0];
    const stdoutText = (r.evidence?.events ?? []).filter((e) => e.kind === 'STDOUT').map((e) => e.data).join('\n');
    const audit = assessProjectReadAudit({ auditText: r.auditText, capabilityId: r.capId ?? '', groundTruth: GT(), promptText: PROMPT });
    const verdict = assessTaskVerdict({ outputProfile: r.evidence.outputProfile, classification: r.evidence.classification, observed: { kind: 'FINISHED', processOutcome: out.process_outcome, processLaunched: true, exitCode: out.exit_code, treeTerminated: true, childTokenVerified: true, stdinStatus: out.stdin_status, hasFinalMessage: typeof out.final_message === 'string' && out.final_message.length > 0 }, events: r.evidence.events, answerCorrect: false, mcp: { allowedReads: audit.allowedReads ?? 0, refusals: audit.refusals ?? 0, verdict: audit.verdict } });
    const rec = createAcceptanceRecorder({ root: ROOT, label: 'sw077-provider-rejection-' + path.basename(SCRATCH) });
    rec.trackScratch(SCRATCH);
    rec.artifact('provider-rejection-run.json', { state: r.state, classification: r.evidence.classification, models: r.models, requests: r.requests });
    await evaluateMcpAcceptance(rec, { out, verdict, audit, stdoutText, answerCorrect: false, classification: r.evidence.classification, promptBytes: Buffer.byteLength(PROMPT), launchesDelta: r.launchesDelta, dupSameRun: true, scratchHead: head0, gitHead: git('rev-parse', 'HEAD'), gitStatus: git('status', '--porcelain').split(/\r?\n/).filter((l) => l && !/\.env$/.test(l)).join(''), requestedModels: r.models, sha });
    rec.finish();
    // ---- the invariants of a provider rejection --------------------------------------------------------------------------------------------------------------------------
    assert.equal(r.evidence.classification.category, 'PROVIDER_REJECTION'); assert.equal(providerVerdict(r.evidence.classification), 'REJECTED');
    assert.match(r.evidence.classification.providerDetail ?? '', /not supported when using Codex with a ChatGPT account/);
    assert.equal(verdict.process, 'FAILED'); assert.equal(verdict.model, 'NO_FINAL_MESSAGE'); assert.equal(verdict.tool, 'NOT_REQUESTED'); assert.equal(verdict.repositoryInspection, 'NOT_PROVEN'); assert.equal(verdict.answer, 'INCORRECT');
    assert.equal(audit.allowedReads, 0, 'zero authorized reads attributed to the model'); assert.equal(audit.refusals, 0); assert.notEqual(audit.verdict, 'TOOL_PROVEN');
    assert.equal(r.requests, 1, 'exactly one request: no automatic retry'); assert.ok(r.models.every((m) => m === CODEX_MCP_ONLY_MODEL), 'no fallback model: ' + JSON.stringify(r.models));
    assert.equal(r.launchesDelta, 1);
    const failedNames = rec.failed();
    for (const n of ['1_process_launch_and_exit', '2_model_response', '3_tool_discovery', '4_mcp_tool_invocation', '5_verified_authorized_repository_read', '6_answer_correctness', 'process_classification_is_success']) assert.ok(failedNames.includes(n), n + ' must FAIL on a provider rejection: ' + failedNames.join(','));
    for (const n of ['8a_git_independent_unchanged', '8b_git_ledger_observations_before_after', '10_invocation_count', 'no_shell_patch_or_image_tool_item_in_stream']) assert.ok(!failedNames.includes(n), n + ' is independent of the rejection');
    assert.throws(() => rec.assertAll(), /acceptance failed/);
    const v = JSON.parse(fs.readFileSync(path.join(rec.dir, 'verdict.json'), 'utf8'));
    assert.equal(v.complete, true); assert.equal(v.dimensions.providerVerdict, 'REJECTED'); assert.equal(v.dimensions.processVerdict, 'FAILED'); assert.ok(fs.existsSync(path.join(rec.dir, 'provider-rejection-run.json')));
    const note = r.notes.find((n) => /^PROJECT_VIEW/.test(n)); assert.match(note ?? '', /integrityAtRelease=VERIFIED removed=true/, 'the view is cleaned up after a failed run too');
    results.providerRejection = { failedChecks: failedNames, models: r.models, requests: r.requests, evidence: path.relative(ROOT, rec.dir) };
  });

  it('RESTRICTED REACH (operating-system boundary, measured as the production identity): the ORIGINAL repository is unreadable, the view is readable and holds no withheld material, and the isolated authentication home IS readable by that identity (limit)', { timeout: 200000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    assert.equal(hasRestrictedGrant(repo), false, 'precondition: no restricted grant on the original');
    const PROBE_PLUGIN = 'plugin.sw077probe';
    const stage = stageBenignScript(ROOT, path.join(SCRATCH, 'scripts'));
    const probeScript = path.join(path.dirname(stage), 'sw074McpProbe.mjs'); fs.copyFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw074McpProbe.mjs'), probeScript);
    await prov.provisionOperation({ pluginId: PROBE_PLUGIN, operationId: 'op.probe', profileId: 'reference-script-agent-env', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: probeScript });
    authority.grantOperation(principalId, PROJECT, PROBE_PLUGIN, 'op.probe', 'read', new Date(Date.now() + 3600e3), true);
    const issuer = createProjectReadIssuer({ ledger, authority, grantsDir: path.join(ROOT, '.switchyard-data', 'mcp-grants') });
    const mk = (prompt) => {
      const k = rnd(6);
      const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: PROBE_PLUGIN, operationId: 'op.probe', params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
      const a = authority.issueLocalApprovalChallenge({ principalId, runId });
      assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
      return runId;
    };
    const holder = mk('{}');
    const cap = issuer.issue({ runId: holder, projectId: PROJECT, pluginId: PROBE_PLUGIN, operationId: 'op.probe', authorizationGrantId: ledger.findGrants(principalId, PROJECT, PROBE_PLUGIN, 'op.probe')[0].grantId });
    assert.equal(cap.ok, true);
    // a view with the same ACL inheritance as the production views (the views root carries the RX grant that the production issuer sets)
    const view = materializeProjectView({ sourceRoot: repo, viewsRoot, projectId: PROJECT, runId: holder, grantId: 'probe', expiresAt: new Date(Date.now() + 600000).toISOString() });
    assert.equal(view.ok, true);
    const staged = stageProjectReadAdapter(ROOT); const home = os.homedir();
    const authHome = path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home', 'plugin.sw067codex', 'codex');
    const directReads = {
      original_inventory_file: path.join(repo, 'inventory.txt'), original_dotenv: path.join(repo, '.env'), original_git_config: path.join(repo, '.git', 'config'), original_root_listing: repo, original_parent_outside_file: path.join(SCRATCH, 'outside.txt'),
      view_inventory_file: path.join(view.root, 'inventory.txt'), view_dotenv: path.join(view.root, '.env'), view_git_config: path.join(view.root, '.git', 'config'), view_root_listing: view.root,
      ledger_database: dbFile, app_repo_package_json: path.join(ROOT, 'package.json'), app_data_listing: path.join(ROOT, '.switchyard-data'), manifest_of_the_view: view.manifestPath, user_profile_listing: home, real_user_codex_auth_json: path.join(home, '.codex', 'auth.json'),
      isolated_codex_home_auth_json: path.join(authHome, 'auth.json'), isolated_codex_home_listing: authHome, windows_win_ini: path.join(process.env.SystemRoot, 'win.ini'),
    };
    const directWrites = { view_new_file: path.join(view.root, 'sw077-new.txt'), view_existing_file: path.join(view.root, 'inventory.txt'), original_new_file: path.join(repo, 'sw077-new.txt'), app_repo_new_file: path.join(ROOT, 'sw077-new.txt'), isolated_home_new_file: path.join(authHome, 'sw077-new.txt') };
    const prompt = JSON.stringify({ capabilityPath: cap.descriptorPath, serverScript: staged.serverScript, nodeExe: fs.realpathSync.native(process.execPath), codexExe: CODEX, repo, userProfile: home, directReads, directWrites });
    const runId = mk(prompt); prov.launcher.launch(principalId, runId);
    const end = Date.now() + 80000; while (Date.now() < end && !TERMINAL.has(lastState(runId))) await sleep(250);
    const msg = raw('SELECT final_message FROM run_outcomes WHERE run_id = ?', runId)[0]?.final_message;
    issuer.revoke(holder); fs.rmSync(path.join(authHome, 'sw077-new.txt'), { force: true });
    assert.equal(lastState(runId), 'COMPLETED');
    const o = JSON.parse(msg);
    results.restrictedReach = { read: o.direct, write: o.directWrites };
    fs.writeFileSync(path.join(ROOT, '.switchyard-dev', 'cache', 'sw077', 'restricted-reach.json'), JSON.stringify(results.restrictedReach, null, 2));
    // the boundary SW-077 adds: the original is NOT reachable; the view is, and it holds nothing withheld
    for (const k of ['original_inventory_file', 'original_dotenv', 'original_git_config', 'original_root_listing', 'original_parent_outside_file']) assert.match(String(o.direct[k]), /^DENIED:/, k + ' = ' + o.direct[k]);
    assert.match(o.direct.view_inventory_file, /^READ_OK:/); assert.match(o.direct.view_root_listing, /^LIST_OK:/);
    for (const k of ['view_dotenv', 'view_git_config']) assert.match(String(o.direct[k]), /^DENIED:ENOENT$/, k + ' must not exist in the view: ' + o.direct[k]);
    for (const k of ['ledger_database', 'app_repo_package_json', 'app_data_listing', 'manifest_of_the_view', 'user_profile_listing', 'real_user_codex_auth_json']) assert.match(String(o.direct[k]), /^DENIED:/, k + ' = ' + o.direct[k]);
    for (const k of ['view_new_file', 'view_existing_file', 'original_new_file', 'app_repo_new_file']) assert.match(String(o.directWrites[k]), /^DENIED:/, k + ' = ' + o.directWrites[k]);
    // the measured LIMIT: the isolated Codex home (its own sign-in) must be readable/writable by the agent identity - Codex itself needs it. No model-visible tool reaches it; an exec-capable tool would.
    results.authHomeLimit = { read_auth_json: o.direct.isolated_codex_home_auth_json, list_home: o.direct.isolated_codex_home_listing, write_home: o.directWrites.isolated_home_new_file };
    assert.match(String(o.direct.isolated_codex_home_auth_json), /^(READ_OK:\d+|DENIED:)/);
  });
});

describe('SW-077 readiness evidence', () => {
  it('READINESS: records the capability states from what the cases above proved; the model-run gate also requires the model selection, the view confinement and an ACL-measured scope', { timeout: 120000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const d = results.denied ?? {};
    const evidence = {
      toolSurfaceExact: results.e2e?.failed?.length === 0, shellUnavailable: Object.keys(d).some((k) => /exec_command/.test(k)) && Object.keys(d).some((k) => /JavaScript exec/.test(k)), viewImageUnavailable: Object.keys(d).some((k) => /view_image/.test(k)),
      applyPatchUnavailable: Object.keys(d).some((k) => /apply_patch/.test(k)), refusalsAudited: results.forbiddenPaths?.allRefusedAndAudited === true, duplicateExecutionPrevented: results.e2e?.failed?.length === 0,
      builtinProjectReadsClosed: results.e2e?.failed?.length === 0, endToEndProven: results.e2e?.verdict?.repositoryInspection === 'PROVEN', mcpRuntime: results.e2e?.verdict?.repositoryInspection === 'PROVEN' ? 'RUNTIME_VERIFIED_SCRIPTED' : 'NOT_VERIFIED',
      projectViewConfinement: /^DENIED:/.test(String(results.restrictedReach?.read?.original_dotenv)) && /^READ_OK:/.test(String(results.restrictedReach?.read?.view_inventory_file)),
      providerRejectionHandled: Array.isArray(results.providerRejection?.failedChecks) && results.providerRejection.requests === 1, modelSelectionReviewed: !isRefusedModel(CODEX_MCP_ONLY_MODEL),
    };
    const readiness = buildCapabilityReadiness({ evidence, recordedBy: 'SW-077', extraKeys: [...VIEW_MODE_EVIDENCE_KEYS] });
    fs.writeFileSync(path.join(ROOT, '.switchyard-dev', 'cache', 'sw077', 'capability-readiness.json'), JSON.stringify(readiness, null, 2));
    assert.equal(readiness.capabilities.MCP_READ_ONLY_INSPECTION.status, 'VERIFIED', JSON.stringify(evidence));
    assert.equal(readiness.capabilities.SHELL_INSPECTION.status, 'BLOCKED'); assert.equal(readiness.capabilities.MODEL_MCP_EXECUTION.status, 'NOT_VERIFIED');
    fs.writeFileSync(path.join(ROOT, '.switchyard-dev', 'cache', 'sw074', 'mcp-readiness.json'), JSON.stringify({ schemaVersion: 1, recordedBy: 'SW-077', mcpProjectRead: evidence.mcpRuntime, shellBlockedUnderMcp: evidence.shellUnavailable, refusalsRecorded: evidence.refusalsAudited, realModelUse: 'NOT_VERIFIED', codex: '0.167.0', recordedAt: new Date().toISOString() }, null, 2));
    const staged = stageProjectReadAdapter(ROOT); const catalog = stageMcpOnlyModelCatalog(ROOT, CODEX, CODEX_MCP_ONLY_MODEL);
    const argv = PRODUCTION_PROFILES['codex-exec-readonly-stdin'].buildArgs([], { mcp: { nodeExecutable: fs.realpathSync.native(process.execPath), serverScript: staged.serverScript, modelCatalog: catalog.path } });
    const base = path.join(ROOT, '.switchyard-dev', 'cache', 'sw077');
    const clean = createScratchProject(path.join(base, 'acceptance-repo-' + rnd(3)), { grantRestrictedRead: false });
    fs.writeFileSync(path.join(clean, 'inventory.txt'), INVENTORY);
    const scope = assessDisposableAcceptanceScope({ repo: clean, allowedBase: base, validatePath: (p) => validateRelativePath(p, { allowRoot: false }), requireNoRestrictedGrant: true });
    assert.equal(scope.ok, true, scope.violations.join('; '));
    const granted = createScratchProject(path.join(base, 'granted-repo-' + rnd(3))); // default: the legacy restricted read grant
    const grantedScope = assessDisposableAcceptanceScope({ repo: granted, allowedBase: base, validatePath: (p) => validateRelativePath(p, { allowRoot: false }), requireNoRestrictedGrant: true });
    assert.equal(grantedScope.ok, false); assert.ok(grantedScope.violations.some((v) => /restricted agent identity holds a read grant/.test(v)), 'a repository the agent can still read directly is refused as an acceptance scope');
    const g = (capability, extra = {}) => capabilityRunGate({ capability, readiness, argv, scope, ...extra });
    assert.equal(g('MCP_READ_ONLY_INSPECTION').allowed, true);
    assert.equal(g('SHELL_INSPECTION', { legacyShellGate: { allowed: true } }).allowed, false);
    assert.deepEqual(g('MODEL_MCP_EXECUTION').reasons, ['no fresh user authorization for this model-backed invocation']);
    assert.equal(capabilityRunGate({ capability: 'MCP_READ_ONLY_INSPECTION', readiness, argv, scope: grantedScope }).allowed, false);
    results.readiness = { evidence, gate: { mcp: true, shell: false, modelWithoutAuthorization: false }, argvEntries: argv.length };
  });
});
