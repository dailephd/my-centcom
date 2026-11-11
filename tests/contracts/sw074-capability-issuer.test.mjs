import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, rmSync, existsSync, readFileSync, realpathSync, copyFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * SW-074 daemon-side capability lifecycle against the REAL authority, ledger and coordinator (no process is launched, no model): a project-read capability exists only while
 * C03 still authorizes the run, and is removed when the grant is revoked, the principal is disabled, the lifetime ends or the run is explicitly released.
 */
const ROOT = resolve(import.meta.dirname, '..', '..');
const dist = (...p) => pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const { SqliteLedger } = await import(dist('storage', 'sqliteLedger.js'));
const { PairedAuthority } = await import(dist('projects', 'pairedAuthority.js'));
const { DurableIntentCoordinator } = await import(dist('runs', 'durableIntentCoordinator.js'));
const { createProvisionedExecution, PRODUCTION_PROFILES, DEV_SMOKE_PROFILES } = await import(dist('runtime', 'provisionedExecution.js'));
const { ExecutionTelemetry } = await import(dist('storage', 'executionTelemetry.js'));
const { createProjectReadIssuer } = await import(dist('context', 'projectReadIssuer.js'));
const { createProjectReadService } = await import(dist('context', 'projectReadService.js'));
const { codexProjectReadMcpArgs } = await import(dist('plugins', 'drivers', 'codexMcpConfig.js'));
const contracts = await import(pathToFileURL(join(ROOT, 'packages', 'contracts', 'dist', 'index.js')).href);

const WORK = join(ROOT, '.switchyard-dev', 'cache', 'sw074', 't', `issuer-${randomBytes(5).toString('hex')}`);
const TOKEN = `TOK-${randomBytes(20).toString('hex')}`;
const PROJECT = 'project.sw074'; const ORIGIN = `chrome-extension://${'e'.repeat(32)}`;
const PLUGIN = 'plugin.sw074'; const OP = 'op.read';
let ledger, authority, coordinator, prov, principalId, repo, issuer, clock = Date.now();

before(async () => {
  mkdirSync(WORK, { recursive: true }); writeFileSync(join(WORK, '.sw074-owner'), 'x');
  repo = join(WORK, 'repo'); mkdirSync(repo, { recursive: true });
  execFileSync('git', ['-C', repo, 'init', '-q'], { windowsHide: true });
  writeFileSync(join(repo, 'inventory.txt'), `token ${TOKEN}\n`);
  repo = realpathSync.native(repo);
  ledger = new SqliteLedger(join(WORK, 'ledger.db')); let p;
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
  authority.registerApprovedProject(PROJECT, repo);
  const ch = authority.issuePairingChallenge(ORIGIN); principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, telemetry: new ExecutionTelemetry(ledger) });
  const script = join(WORK, 'referenceEcho.mjs'); copyFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'benign', 'referenceEcho.mjs'), script);
  await prov.provisionOperation({ pluginId: PLUGIN, operationId: OP, profileId: 'reference-script-stdin', executablePath: realpathSync.native(process.execPath), codeInputPath: script });
  issuer = createProjectReadIssuer({ ledger, authority, grantsDir: join(WORK, 'grants'), now: () => clock });
});
after(() => { try { ledger?.close(); } catch { /* closed */ } try { if (existsSync(join(WORK, '.sw074-owner'))) rmSync(WORK, { recursive: true, force: true }); } catch { /* retained */ } });

function newRun(grantMs = 3600e3) {
  const k = randomBytes(6).toString('hex');
  const grantId = authority.grantOperation(principalId, PROJECT, PLUGIN, OP, 'read', new Date(Date.now() + grantMs), true);
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: `req.${k}`, idempotencyKey: `idem.${k}`, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, params: { prompt: 'p' }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
  return { runId, grantId, inv: { projectId: PROJECT, pluginId: PLUGIN, operationId: OP, authorizationGrantId: grantId } };
}

test('a capability is issued only for an authorized run, bound to its run, project and canonical root, and serves the project through the real read service', () => {
  const r = newRun();
  const i = issuer.issue({ runId: r.runId, ...r.inv });
  assert.equal(i.ok, true);
  const cap = contracts.ProjectReadCapabilitySchema.parse(JSON.parse(readFileSync(i.descriptorPath, 'utf8')));
  assert.equal(cap.auditRequired, true);
  assert.equal(cap.runId, r.runId); assert.equal(cap.projectId, PROJECT); assert.equal(cap.canonicalRoot.toLowerCase(), repo.toLowerCase()); assert.equal(cap.capabilityId, i.capabilityId);
  assert.ok(Date.parse(cap.expiresAt) - Date.parse(cap.issuedAt) <= contracts.PROJECT_READ_LIMITS.maxLifetimeMs);
  const svc = createProjectReadService({ auditPath: join(WORK, `a-${randomBytes(4).toString("hex")}.jsonl`), capabilityPath: i.descriptorPath, expect: { runId: r.runId, projectId: PROJECT } });
  assert.ok(svc.ok);
  const read = svc.value.call('read_project_text', { path: 'inventory.txt' });
  assert.equal(read.ok, true); assert.ok(read.value.text.includes(TOKEN)); assert.equal(read.value.provenance.runId, r.runId);
  assert.equal(issuer.revoke(r.runId), true); assert.equal(existsSync(i.descriptorPath), false);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).code, 'CAPABILITY_REVOKED');
});

test('issuance fails closed: unknown run, mismatched project/plugin/operation, revoked grant', () => {
  assert.equal(issuer.issue({ runId: 'run.nope', ...newRun().inv }).code, 'RUN_UNKNOWN');
  const r = newRun();
  assert.equal(issuer.issue({ runId: r.runId, ...r.inv, projectId: 'project.other' }).code, 'RUN_MISMATCH');
  assert.equal(issuer.issue({ runId: r.runId, ...r.inv, pluginId: 'plugin.other' }).code, 'RUN_MISMATCH');
  assert.equal(issuer.issue({ runId: r.runId, ...r.inv, operationId: 'op.other' }).code, 'RUN_MISMATCH');
  const r2 = newRun(); authority.revokeGrant(r2.grantId);
  // other unexpired grants of this principal/operation may still admit the launch; revoke every grant to prove the denial
  for (const g of ledger.findGrants(principalId, PROJECT, PLUGIN, OP)) authority.revokeGrant(g.grantId);
  assert.equal(issuer.issue({ runId: r2.runId, ...r2.inv }).code, 'NOT_AUTHORIZED');
});

test('revocation: a revoked grant, a disabled principal and an expired lifetime remove the capability at the next sweep, and the running server then denies', () => {
  // revoked grant
  let r = newRun(); let i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  let svc = createProjectReadService({ auditPath: join(WORK, `a-${randomBytes(4).toString("hex")}.jsonl`), capabilityPath: i.descriptorPath }); assert.ok(svc.ok);
  assert.equal(svc.value.call('get_project_file_metadata', { path: 'inventory.txt' }).ok, true);
  assert.deepEqual(issuer.sweep(), [], 'still authorized: nothing is revoked');
  for (const g of ledger.findGrants(principalId, PROJECT, PLUGIN, OP)) authority.revokeGrant(g.grantId);
  assert.deepEqual(issuer.sweep(), [i.capabilityId]);
  assert.equal(existsSync(i.descriptorPath), false);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).code, 'CAPABILITY_REVOKED');
  // expired lifetime
  r = newRun(); i = issuer.issue({ runId: r.runId, ...r.inv }, { lifetimeMs: 1000 }); assert.ok(i.ok);
  clock += 5000;
  assert.deepEqual(issuer.sweep(), [i.capabilityId]); assert.equal(existsSync(i.descriptorPath), false);
  // disabled principal
  r = newRun(); i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  svc = createProjectReadService({ auditPath: join(WORK, `a-${randomBytes(4).toString("hex")}.jsonl`), capabilityPath: i.descriptorPath }); assert.ok(svc.ok);
  assert.equal(authority.revokePrincipal(principalId), true);
  assert.deepEqual(issuer.sweep(), [i.capabilityId]);
  assert.equal(svc.value.call('list_project_entries', {}).code, 'CAPABILITY_REVOKED');
});

test('the Codex adapter builds only the reviewed configuration: one stdio server, exact tool allowlist, approve only for those tools, two env names, no shell', () => {
  const a = codexProjectReadMcpArgs({ nodeExecutable: process.execPath, serverScript: join(ROOT, 'apps', 'daemon', 'dist', 'transports', 'mcp', 'localProjectReadServer.js'), modelCatalog: join(ROOT, 'apps', 'daemon', 'dist', 'transports', 'mcp', 'localProjectReadServer.js') });
  const kv = a.filter((_, i) => i % 2 === 1);
  assert.ok(a.filter((_, i) => i % 2 === 0).every((x) => x === '-c'));
  // SW-075: besides the single server table, ONLY the reviewed MCP-only tool surface (pinned model, hosted search off, one feature table, the staged catalogue) is set
  assert.ok(kv.every((x) => x.startsWith('mcp_servers.centcom_project.') || /^(model=|web_search=|features=|model_catalog_json=|project_doc_max_bytes=|skills=)/.test(x)), 'nothing outside the single server table and the reviewed tool surface is set');
  assert.ok(kv.some((x) => x.startsWith('mcp_servers.centcom_project.enabled_tools=["list_project_entries","read_project_text","get_project_file_metadata"]')));
  assert.equal(kv.filter((x) => x.includes('.approval_mode=')).length, 3); assert.ok(kv.filter((x) => x.includes('.approval_mode=')).every((x) => x.endsWith('="approve"')));
  assert.ok(kv.some((x) => x === `mcp_servers.centcom_project.env_vars=["${contracts.PROJECT_READ_ENV_CAPABILITY}","TEMP"]`));
  assert.ok(kv.some((x) => x === 'mcp_servers.centcom_project.required=true'));
  assert.ok(!kv.filter((x) => x.startsWith('mcp_servers.')).some((x) => /url|bearer|http|shell|sandbox|approval_policy|dangerously|danger-full/i.test(x)));
  assert.ok(!kv.some((x) => /sandbox|approval_policy|dangerously|danger-full|exec_policy|rules/i.test(x)), 'no sandbox/approval/rule setting anywhere');
  for (const bad of [{ nodeExecutable: 'node', serverScript: 'x.js' }, { nodeExecutable: process.execPath, serverScript: 'C:\\a\\..\\b.js' }, { nodeExecutable: process.execPath, serverScript: 'C:\\a\\b\u0000.js' }])
    assert.throws(() => codexProjectReadMcpArgs(bad), /CODEX_MCP_CONFIG_INVALID/);
});

test('the production Codex profile registers the MCP server and keeps every earlier argument; the mock-provider harness profile is DEV-only and shell access is not enabled', () => {
  const mcp = { nodeExecutable: process.execPath, serverScript: join(ROOT, 'apps', 'daemon', 'dist', 'transports', 'mcp', 'localProjectReadServer.js'), modelCatalog: join(ROOT, 'apps', 'daemon', 'dist', 'transports', 'mcp', 'localProjectReadServer.js') };
  const prod = PRODUCTION_PROFILES['codex-exec-readonly-stdin'];
  const without = prod.buildArgs([]); const withMcp = prod.buildArgs([], { mcp });
  assert.deepEqual(withMcp.slice(0, without.length), without, 'the pre-existing restrictive argv is a strict prefix');
  assert.deepEqual(without, ['exec', '--json', '--ephemeral', '--sandbox', 'read-only', '--skip-git-repo-check', '-c', 'cli_auth_credentials_store=file']);
  const all = withMcp.join(' ');
  assert.ok(!/dangerously|danger-full-access|workspace-write|--full-auto|approval_policy|exec_policy|rules|bypass/i.test(all), 'no weaker sandbox, approval or rule setting was added');
  assert.equal(prod.projectReadMcp, true);
  assert.ok(!('codex-exec-mock-provider-mcp-stdin' in PRODUCTION_PROFILES) && 'codex-exec-mock-provider-mcp-stdin' in DEV_SMOKE_PROFILES);
  assert.throws(() => DEV_SMOKE_PROFILES['codex-exec-mock-provider-mcp-stdin'].buildArgs([], { mcp }), /MOCK_PORT_MISSING/);
  const dev = DEV_SMOKE_PROFILES['codex-exec-mock-provider-mcp-stdin'].buildArgs([], { mcp, devMockResponsesPort: 45678 });
  assert.ok(dev.includes('model_providers.mock.base_url="http://127.0.0.1:45678/v1"'), 'loopback only');
  assert.ok(dev.join(' ').includes('mcp_servers.centcom_project.enabled_tools='));
  for (const bad of [0, 80, 70000, 1.5, '45678', undefined]) assert.throws(() => DEV_SMOKE_PROFILES['codex-exec-mock-provider-mcp-stdin'].buildArgs([], { mcp, devMockResponsesPort: bad }), /MOCK_PORT_MISSING/);
});
