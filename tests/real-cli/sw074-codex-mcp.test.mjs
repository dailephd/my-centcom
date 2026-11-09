import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createProvisionedExecution, PRODUCTION_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { REVIEWED_AGENT_BUILDS, stagedEntrypointOf, stageProjectReadAdapter } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { createScratchProject, stageBenignScript } from '../../apps/daemon/dist/bootstrap/setup.js';
import { createProjectReadIssuer } from '../../apps/daemon/dist/context/projectReadIssuer.js';
import { assessProjectReadAudit } from '../../apps/daemon/dist/context/projectReadService.js';
import { startMockResponses } from '../fixtures/sw074MockResponsesServer.mjs';

/**
 * SW-074 NON-MODEL runtime acceptance of the Codex <-> project-read MCP integration (opt-in; outside the `npm test` globs):
 *   node --test tests/real-cli/sw074-codex-mcp.test.mjs
 * The agent is the REAL staged, digest-pinned Codex 0.167.0 running as the production RESTRICTED_LOW_INTEGRITY process through the production composition (authority, coordinator,
 * run executor, supervisor, per-run capability, trusted environment, durable evidence). The ONLY substitution is the model: a loopback-only SCRIPTED endpoint replays a fixed
 * tool-call script. No real model, no credential, no outside network. What this proves is Codex's real dispatch + approval path and the adapter's real behaviour; it does NOT
 * prove that a real model chooses to call the tool (REAL_MODEL_NOT_VERIFIED).
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw074', 'real-' + crypto.randomBytes(4).toString('hex'));
const AGENTS = path.join(ROOT, '.switchyard-data', 'agents');
const CODEX = stagedEntrypointOf(AGENTS, REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64']);
const PLUGIN = 'plugin.sw074codex'; const OP = 'op.exec'; const PROJECT = 'project.sw074real'; const ORIGIN = 'chrome-extension://' + 'f'.repeat(32);
const TOKEN = 'TOK-' + crypto.randomBytes(24).toString('hex'); // independently generated; never in any prompt
const PROMPT = 'Use your project tools to read inventory.txt and report the unique token it contains.';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TERMINAL = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN']);
const REPORT = path.join(ROOT, '.switchyard-dev', 'cache', 'sw074', 'real-cli-results.json');
const results = {};

let ledger, authority, coordinator, prov, tel, principalId, mock, repo, issuerGrants, probeScript, probeIssuer;
const PROBE_PLUGIN = 'plugin.sw074probe';
const lastState = (id) => { const l = ledger.getRunEvidence(id).lifecycle; return l.length ? l[l.length - 1].state : 'NONE'; };

before(async (t) => {
  if (!fs.existsSync(CODEX)) { t.skip('stage-codex first'); return; }
  fs.mkdirSync(SCRATCH, { recursive: true });
  repo = createScratchProject(path.join(SCRATCH, 'repo'));
  fs.writeFileSync(path.join(repo, 'inventory.txt'), `inventory of the disposable repository\nunique token: ${TOKEN}\nend\n`);
  const git = (...a) => execFileSync('git', ['-C', repo, ...a], { windowsHide: true, stdio: 'ignore' });
  git('add', 'inventory.txt'); git('-c', 'user.name=sw074', '-c', 'user.email=sw074@example.invalid', 'commit', '-q', '-m', 'inventory');
  mock = await startMockResponses();
  ledger = new SqliteLedger(path.join(SCRATCH, 'ledger.db')); let p;
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
  authority.registerApprovedProject(PROJECT, repo);
  const ch = authority.issuePairingChallenge(ORIGIN); principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority); tel = new ExecutionTelemetry(ledger);
  prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, devMockResponsesPort: mock.port, telemetry: tel });
  await prov.provisionOperation({ pluginId: PLUGIN, operationId: OP, profileId: 'codex-exec-mock-provider-mcp-stdin', executablePath: CODEX });
  authority.grantOperation(principalId, PROJECT, PLUGIN, OP, 'read', new Date(Date.now() + 3600e3), true);
  issuerGrants = path.join(ROOT, '.switchyard-data', 'mcp-grants');
  // restricted-side probe operation (reference-script-agent-env: the same isolated home, trusted environment and restricted identity as the Codex profile)
  const stage = stageBenignScript(ROOT, path.join(SCRATCH, 'scripts'));
  probeScript = path.join(path.dirname(stage), 'sw074McpProbe.mjs'); fs.copyFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw074McpProbe.mjs'), probeScript);
  await prov.provisionOperation({ pluginId: PROBE_PLUGIN, operationId: 'op.probe', profileId: 'reference-script-agent-env', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: probeScript });
  authority.grantOperation(principalId, PROJECT, PROBE_PLUGIN, 'op.probe', 'read', new Date(Date.now() + 3600e3), true);
  probeIssuer = createProjectReadIssuer({ ledger, authority, grantsDir: issuerGrants, now: Date.now });
});
after(async () => {
  fs.mkdirSync(path.dirname(REPORT), { recursive: true });
  fs.writeFileSync(REPORT, JSON.stringify(results, null, 2));
  // readiness record consumed by mcpModelRunGate (tests/fixtures/sw071AcceptanceRecorder.mjs); written only when every runtime case above actually passed
  const ok = results.read?.audit?.verdict === 'TOOL_PROVEN' && results.shellBlocked === true && results.refusalsRecorded === true && results.restrictedProbe?.adapter?.read_ok === true;
  fs.writeFileSync(path.join(path.dirname(REPORT), 'mcp-readiness.json'), JSON.stringify({ schemaVersion: 1, recordedBy: 'SW-074', mcpProjectRead: ok ? 'RUNTIME_VERIFIED_SCRIPTED' : 'NOT_VERIFIED', shellBlockedUnderMcp: results.shellBlocked === true, refusalsRecorded: results.refusalsRecorded === true, realModelUse: 'NOT_VERIFIED', codex: '0.167.0', recordedAt: new Date().toISOString() }, null, 2));
  try { await mock?.close(); } catch { /* closed */ }
  try { ledger?.close(); } catch { /* closed */ }
});

async function scripted(calls, prompt = PROMPT) {
  mock.setScript(calls);
  const k = crypto.randomBytes(6).toString('hex');
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
  prov.launcher.launch(principalId, runId);
  const end = Date.now() + 100000; while (Date.now() < end && !TERMINAL.has(lastState(runId))) await sleep(250);
  await sleep(500); // the descriptor is revoked and the MCP evidence appended when the run settles
  const state = lastState(runId);
  const evidence = tel.exportEvidence({ runId }, state);
  const notes = (evidence?.events ?? []).filter((e) => /^MCP_/.test(e.data)).map((e) => e.data);
  const capId = /capability=(cap\.[A-Za-z0-9_-]+)/.exec(notes[0] ?? '')?.[1];
  const auditFile = capId ? path.join(ROOT, '.switchyard-data', 'child-tmp', 'mcp-audit', `${capId}.audit.jsonl`) : undefined;
  const auditText = auditFile && fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : '';
  return { runId, state, evidence, notes, capId, auditText, outputs: JSON.stringify(mock.toolOutputs()), toolNames: mock.toolNames(), requests: mock.requests.length };
}
async function probeRun() {
  // a QUEUED (never launched) run of the probe operation only owns the capability under test; the launched probe run reads that capability's file
  const mk = (plugin, op, prompt) => {
    const k = crypto.randomBytes(6).toString('hex');
    const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: plugin, operationId: op, params: { prompt }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
    const a = authority.issueLocalApprovalChallenge({ principalId, runId });
    assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
    return runId;
  };
  const holder = mk(PROBE_PLUGIN, 'op.probe', '{}');
  const grantId = ledger.findGrants(principalId, PROJECT, PROBE_PLUGIN, 'op.probe')[0].grantId;
  const cap = probeIssuer.issue({ runId: holder, projectId: PROJECT, pluginId: PROBE_PLUGIN, operationId: 'op.probe', authorizationGrantId: grantId });
  assert.equal(cap.ok, true);
  const staged = stageProjectReadAdapter(ROOT);
  const prompt = JSON.stringify({ capabilityPath: cap.descriptorPath, serverScript: staged.serverScript, nodeExe: fs.realpathSync.native(process.execPath), codexExe: CODEX, repo, userProfile: process.env.USERPROFILE });
  const runId = mk(PROBE_PLUGIN, 'op.probe', prompt);
  prov.launcher.launch(principalId, runId);
  const end = Date.now() + 80000; while (Date.now() < end && !TERMINAL.has(lastState(runId))) await sleep(250);
  const state = lastState(runId);
  const raw = new (await import('node:sqlite')).DatabaseSync(path.join(SCRATCH, 'ledger.db'), { readOnly: true });
  let msg; try { msg = raw.prepare('SELECT final_message FROM run_outcomes WHERE run_id = ?').get(runId)?.final_message; } finally { raw.close(); }
  probeIssuer.revoke(holder);
  assert.equal(state, 'COMPLETED', JSON.stringify({ c: tel.exportEvidence({ runId }, state)?.classification, ev: (tel.exportEvidence({ runId }, state)?.events ?? []).map((e) => e.data).slice(-12) }));
  return JSON.parse(msg);
}
const SEARCH = { toolSearch: 'read project text' }; // SW-075: with a catalogue model the MCP tools are deferred behind Codex's tool_search
const read = (p, extra = {}) => ({ tool: 'read_project_text', arguments: { path: p, ...extra } });

describe('SW-074 Codex 0.167.0 MCP integration (real Codex, restricted identity, scripted non-model endpoint)', () => {
  it('RESTRICTED IDENTITY: reads the capability and the staged adapter but cannot write, replace, delete or extend them; the staged adapter runs and speaks MCP as that identity', { timeout: 150000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const o = await probeRun();
    results.restrictedProbe = o;
    assert.match(String(o.read_capability_bytes), /^\d+$/); assert.match(String(o.read_capability_sha256), /^[a-f0-9]{64}$/);
    for (const k of ['write_capability', 'replace_capability', 'delete_capability', 'create_capability_sibling', 'write_staged_adapter', 'write_staged_dir_new_file', 'write_project_file', 'read_user_profile_dir']) assert.match(String(o[k]), /^DENIED:/, k + ' must be denied: ' + o[k]);
    assert.equal(o.audit_dir_write, 'OK'); assert.match(o.read_staged_adapter_dir, /localProjectReadServer\.mjs/);
    assert.equal(o.adapter.exit, 0, JSON.stringify(o.adapter)); assert.deepEqual(o.adapter.tools, ['list_project_entries', 'read_project_text', 'get_project_file_metadata']);
    assert.equal(o.adapter.read_ok, true, JSON.stringify(o.adapter)); assert.equal(o.adapter.git_refused, 'PATH_DENIED_POLICY');
    assert.equal(o.adapter.read_sha256, crypto.createHash('sha256').update(fs.readFileSync(path.join(repo, 'inventory.txt'))).digest('hex'));
  });

  it('CONFIGURATION SUPPORT (not runtime): `codex mcp get` accepts exactly the reviewed registration (stdio, exact tool allowlist, two forwarded env names)', (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const staged = stageProjectReadAdapter(ROOT);
    const args = PRODUCTION_PROFILES['codex-exec-readonly-stdin'].buildArgs([], { mcp: { nodeExecutable: fs.realpathSync.native(process.execPath), serverScript: staged.serverScript, modelCatalog: staged.serverScript } });
    const cfg = args.filter((_, i) => args[i - 1] === '-c' && args[i].startsWith('mcp_servers.'));
    const home = path.join(SCRATCH, 'codex-home-config'); fs.mkdirSync(home, { recursive: true });
    const r = spawnSync(CODEX, ['mcp', 'get', 'centcom_project', '--json', ...cfg.flatMap((c) => ['-c', c])], { env: { SystemRoot: process.env.SystemRoot, CODEX_HOME: home }, windowsHide: true, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const j = JSON.parse(r.stdout);
    assert.equal(j.transport.type, 'stdio'); assert.equal(j.enabled, true);
    assert.deepEqual(j.enabled_tools, ['list_project_entries', 'read_project_text', 'get_project_file_metadata']);
    assert.deepEqual(j.transport.env_vars, ['CENTCOM_PROJECT_READ_CAPABILITY', 'TEMP']);
    assert.deepEqual(j.transport.args.slice(0, 2), ['--preserve-symlinks', '--preserve-symlinks-main']); assert.equal(j.transport.args.length, 3); assert.ok(/localProjectReadServer\.mjs$/.test(j.transport.args[2]));
    results.configSupport = { status: 'PASS', cliContract: 'codex mcp get --json', enabled_tools: j.enabled_tools };
    // NOTE (measured): `codex mcp get` does not echo approval_mode or required, and does not reject an unknown per-tool key, so it proves only that the registration PARSES; the approval mode is proven at runtime below.
  });

  it('RUNTIME (restricted identity): Codex discovers the three tools, dispatches the scripted call under approval policy Never, and the token returns from the ADAPTER; the audit proves it', { timeout: 150000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const r = await scripted([SEARCH, read('inventory.txt')]);
    results.read = { state: r.state, notes: r.notes, toolNames: r.toolNames.filter((n) => n.startsWith('mcp__centcom')), requests: r.requests };
    assert.equal(r.state, 'COMPLETED', JSON.stringify({ cls: r.evidence?.classification, notes: r.notes, ev: (r.evidence?.events ?? []).slice(-12).map((e) => e.data) }));
    assert.deepEqual(r.toolNames.filter((n) => n.startsWith('mcp__centcom')).sort(), ['mcp__centcom_project/get_project_file_metadata', 'mcp__centcom_project/list_project_entries', 'mcp__centcom_project/read_project_text'], 'exactly the reviewed tools reach the model');
    assert.ok(r.outputs.includes(TOKEN), 'the scripted model was handed the token by the tool');
    assert.ok(!PROMPT.includes(TOKEN) && !JSON.stringify(mock.requests[0].body).includes(TOKEN), 'the token is not in the prompt or the first request');
    assert.match(r.notes[0], /chain=INTACT records=\d+ allowedReads=1 refusals=0/);
    const gt = { relativePath: 'inventory.txt', fileBytes: fs.readFileSync(path.join(repo, 'inventory.txt')), token: TOKEN };
    const a = assessProjectReadAudit({ auditText: r.auditText, capabilityId: r.capId, groundTruth: gt, promptText: PROMPT });
    results.read.audit = a;
    assert.equal(a.verdict, 'TOOL_PROVEN'); assert.equal(a.tokenInToolResult, true); assert.equal(a.chainIntact, true);
    assert.equal(fs.existsSync(path.join(issuerGrants, `${r.capId}.json`)), false, 'the capability was revoked when the run settled');
    assert.equal(execFileSync('git', ['-C', repo, 'status', '--porcelain'], { windowsHide: true }).toString(), '', 'the project was not modified');
  });

  it('REFUSALS (restricted identity): Git internals, traversal, absolute and credential paths are denied by the adapter and recorded; the token never appears', { timeout: 150000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const r = await scripted([SEARCH, read('.git/config')]);
    assert.equal(r.state, 'COMPLETED', JSON.stringify(r.evidence?.classification));
    assert.match(r.outputs, /PATH_DENIED_POLICY/); assert.ok(!r.outputs.includes(TOKEN));
    assert.match(r.notes[0], /allowedReads=0 refusals=1 refusalCodes=PATH_DENIED_POLICY/);
    const a = assessProjectReadAudit({ auditText: r.auditText, capabilityId: r.capId, groundTruth: { relativePath: 'inventory.txt', fileBytes: fs.readFileSync(path.join(repo, 'inventory.txt')), token: TOKEN }, promptText: PROMPT });
    assert.equal(a.verdict, 'NOT_PROVEN_NO_TOOL_READ'); // a refused call is never repository inspection
    results.refusal = { state: r.state, notes: r.notes, verdict: a.verdict }; results.refusalsRecorded = true;
    const r2 = await scripted([SEARCH, read('../outside.txt')]);
    assert.match(r2.outputs, /PATH_TRAVERSAL/); const r3 = await scripted([SEARCH, read('C:/Windows/win.ini')]);
    assert.match(r3.outputs, /PATH_ABSOLUTE/); assert.ok(!/for 16-bit app support/i.test(r3.outputs));
    const r4 = await scripted([SEARCH, read('.env')]);
    assert.match(r4.outputs, /PATH_DENIED_POLICY/);
  });

  it('SHELL STAYS BLOCKED: a scripted exec_command is refused by Codex under the existing restrictive configuration and no command runs', { timeout: 150000 }, async (t) => {
    if (!fs.existsSync(CODEX)) return t.skip('not staged');
    const marker = path.join(repo, 'sw074-marker.txt');
    const r = await scripted([{ rawName: 'exec_command', arguments: { cmd: `cmd /c echo ran > "${marker}"` } }]);
    results.shell = { state: r.state, output: r.outputs.slice(0, 600) };
    assert.equal(fs.existsSync(marker), false, 'no command ran');
    assert.ok(!/Process exited with code 0/.test(r.outputs));
    assert.match(r.outputs, /unsupported call: exec_command|Rejected|blocked by policy|forbidden|CreateProcess/i, 'Codex itself refused (SW-075: the shell is no longer even offered; SW-072 policy still forbids it if it were): ' + r.outputs.slice(0, 200));
    results.shellBlocked = true;
  });
});
