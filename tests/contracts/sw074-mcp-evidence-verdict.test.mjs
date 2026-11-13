import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { mcpModelRunGate } from '../fixtures/sw071AcceptanceRecorder.mjs';

/** SW-074 task verdict with MCP evidence (SW-068/SW-071 requirements retained) and the MCP-path model-run gate. No process, no model. */
const ROOT = resolve(import.meta.dirname, '..', '..');
const dist = (...p) => pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const { assessTaskVerdict } = await import(dist('runtime', 'executionDiagnostics.js'));
const { codexProjectReadMcpArgs } = await import(dist('plugins', 'drivers', 'codexMcpConfig.js'));
const contracts = await import(pathToFileURL(join(ROOT, 'packages', 'contracts', 'dist', 'index.js')).href);

const finished = { kind: 'FINISHED', hasFinalMessage: true };
const base = (over = {}) => ({ outputProfile: 'codex-exec-jsonl-v1', classification: { category: null, basis: 'NOT_DETERMINED', causeDetermined: true, rule: 'none', evidenceSeq: [], lastConfirmedStage: 'OUTCOME_COMMITTED' }, observed: finished, events: [], ...over });

test('verdict: a verified MCP read plus a correct answer proves inspection; the answer without the verified read does not', () => {
  const ok = assessTaskVerdict(base({ answerCorrect: true, mcp: { allowedReads: 1, refusals: 0, verdict: 'TOOL_PROVEN' } }));
  assert.deepEqual([ok.process, ok.model, ok.tool, ok.answer, ok.repositoryInspection], ['SUCCEEDED', 'COMPLETED', 'SUCCEEDED', 'CORRECT', 'PROVEN']);
  contracts.TaskVerdictSchema.parse(ok);
  // the token is in the prompt (or the audit is untrusted / empty): a correct answer is NOT inspection
  for (const verdict of ['NOT_PROVEN_TOKEN_IN_PROMPT', 'NOT_PROVEN_AUDIT_UNTRUSTED', 'NOT_PROVEN_NO_TOOL_READ', 'NOT_PROVEN_DIGEST_MISMATCH'])
    assert.equal(assessTaskVerdict(base({ answerCorrect: true, mcp: { allowedReads: 1, refusals: 0, verdict } })).repositoryInspection, 'NOT_PROVEN', verdict);
  // no MCP evidence at all and no shell item: nothing was requested, so a correct answer is not inspection
  const none = assessTaskVerdict(base({ answerCorrect: true }));
  assert.deepEqual([none.tool, none.repositoryInspection], ['NOT_REQUESTED', 'NOT_PROVEN']);
});

test('verdict: refused MCP calls are REFUSED, never inspection; a mix is PARTIAL; exit 0 alone is not task success', () => {
  const refused = assessTaskVerdict(base({ answerCorrect: false, mcp: { allowedReads: 0, refusals: 2, verdict: 'NOT_PROVEN_NO_TOOL_READ' } }));
  assert.deepEqual([refused.tool, refused.repositoryInspection, refused.toolCounts.refused], ['REFUSED', 'REFUSED', 2]);
  const refusedButCorrectAnswer = assessTaskVerdict(base({ answerCorrect: true, mcp: { allowedReads: 0, refusals: 1, verdict: 'NOT_PROVEN_NO_TOOL_READ' } }));
  assert.equal(refusedButCorrectAnswer.repositoryInspection, 'REFUSED');
  const mixed = assessTaskVerdict(base({ answerCorrect: true, mcp: { allowedReads: 1, refusals: 1, verdict: 'TOOL_PROVEN' } }));
  assert.deepEqual([mixed.tool, mixed.repositoryInspection], ['PARTIAL', 'PROVEN']);
  const exitZeroOnly = assessTaskVerdict(base({ observed: finished }));
  assert.deepEqual([exitZeroOnly.process, exitZeroOnly.answer, exitZeroOnly.repositoryInspection], ['SUCCEEDED', 'NOT_CHECKED', 'NOT_PROVEN']);
});

const goodReadiness = { mcpProjectRead: 'RUNTIME_VERIFIED_SCRIPTED', shellBlockedUnderMcp: true, refusalsRecorded: true };
const prodArgv = () => ['exec', '--json', '--ephemeral', '--sandbox', 'read-only', '--skip-git-repo-check', '-c', 'cli_auth_credentials_store=file',
  ...codexProjectReadMcpArgs({ nodeExecutable: process.execPath, serverScript: join(ROOT, '.switchyard-data', 'mcp-adapter', 'x', 'localProjectReadServer.mjs'), modelCatalog: join(ROOT, '.switchyard-data', 'mcp-adapter', 'c', 'models.json') })];

test('MCP-path model-run gate: opens only with recorded scripted-runtime readiness and the exact reviewed registration', () => {
  assert.deepEqual(mcpModelRunGate({ readiness: goodReadiness, argv: prodArgv() }), { allowed: true, reasons: [] });
  assert.equal(mcpModelRunGate({ readiness: undefined, argv: prodArgv() }).allowed, false);
  assert.equal(mcpModelRunGate({ readiness: { ...goodReadiness, mcpProjectRead: 'CONFIG_ONLY' }, argv: prodArgv() }).allowed, false);
  assert.equal(mcpModelRunGate({ readiness: { ...goodReadiness, shellBlockedUnderMcp: false }, argv: prodArgv() }).allowed, false);
  assert.equal(mcpModelRunGate({ readiness: { ...goodReadiness, refusalsRecorded: false }, argv: prodArgv() }).allowed, false);
  const widened = [...prodArgv(), '-c', 'sandbox_mode="danger-full-access"'];
  assert.match(mcpModelRunGate({ readiness: goodReadiness, argv: widened }).reasons.join(' '), /widens authority/);
  const second = [...prodArgv(), '-c', 'mcp_servers.other.command="x"'];
  assert.match(mcpModelRunGate({ readiness: goodReadiness, argv: second }).reasons.join(' '), /exactly the reviewed MCP server/);
  const noAllow = prodArgv().filter((a) => !a.includes('enabled_tools'));
  assert.match(mcpModelRunGate({ readiness: goodReadiness, argv: noAllow }).reasons.join(' '), /allowlist/);
});

test('ownership and boundaries (static): stdio remains a thin C07 transport, the authenticated gateway is separate, and C07 has no process or network capability', () => {
  const src = (...p) => fs.readFileSync(join(ROOT, 'apps', 'daemon', 'src', ...p), 'utf8');
  const server = src('transports', 'mcp', 'localProjectReadServer.ts');
  assert.match(server, /from '\.\.\/\.\.\/context\/projectReadService\.js'/);
  assert.ok(!/projects\/pairedAuthority|storage\/sqliteLedger|fastify|http\.createServer|node:net|child_process/.test(server), 'the transport has no authority, ledger, server or process of its own');
  assert.deepEqual(fs.readdirSync(join(ROOT, 'apps', 'daemon', 'src', 'transports', 'mcp')).sort(), ['gatewayServer.ts', 'localProjectReadServer.ts'], 'SW-104 adds only the separately owned gateway; the stdio adapter is not repurposed');
  assert.doesNotMatch(src('transports', 'mcp', 'gatewayServer.ts'), /child_process|boundedProcessHost|localProjectReadServer|process\.stdin|process\.stdout/, 'the gateway cannot launch a process or commandeer local stdio');
  const core = src('context', 'projectReadService.ts');
  assert.ok(!/child_process|node:net|node:http|fetch\(|spawn|exec\(/.test(core));
  const codex = src('plugins', 'drivers', 'codexMcpConfig.ts');
  assert.match(codex, /mcp_servers\./); // provider-specific wording is confined to the Codex driver file
  for (const f of [core, server, src('context', 'projectReadIssuer.ts')]) assert.ok(!/mcp_servers|codex/i.test(f.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '').replace("'.codex'", '')), 'no Codex-specific code outside the Codex driver (the .codex deny-list entry is a path policy, not integration)');
});
