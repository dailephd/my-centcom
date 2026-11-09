import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { mkdirSync, writeFileSync, rmSync, existsSync, readFileSync, realpathSync, copyFileSync, symlinkSync, appendFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * SW-075 offline suites (no model, no external CLI launched, except the pinned staged codex.exe's read-only `debug models` for the catalogue digest when it is staged):
 *   A. revocation semantics (exact guarantees: expiry, revoked grant, in-flight, replaced record, adapter restart, daemon restart, concurrent processes, audit-store failure, latency)
 *   B. capability-specific readiness gates and the tool-surface pin
 *   C. the disposable acceptance-scope assessor and the reviewed MCP-only catalogue derivation
 */
const ROOT = resolve(import.meta.dirname, '..', '..');
const dist = (...p) => pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const { SqliteLedger } = await import(dist('storage', 'sqliteLedger.js'));
const { PairedAuthority } = await import(dist('projects', 'pairedAuthority.js'));
const { DurableIntentCoordinator } = await import(dist('runs', 'durableIntentCoordinator.js'));
const { createProvisionedExecution, PRODUCTION_PROFILES, DEV_SMOKE_PROFILES } = await import(dist('runtime', 'provisionedExecution.js'));
const { ExecutionTelemetry } = await import(dist('storage', 'executionTelemetry.js'));
const { createProjectReadIssuer, PROJECT_READ_SWEEP_INTERVAL_MS } = await import(dist('context', 'projectReadIssuer.js'));
const { createProjectReadService, assessProjectReadAudit, validateRelativePath } = await import(dist('context', 'projectReadService.js'));
const { codexProjectReadMcpArgs, CODEX_MCP_ONLY_DISABLED_FEATURES, CODEX_MCP_ONLY_MODEL } = await import(dist('plugins', 'drivers', 'codexMcpConfig.js'));
const { deriveMcpOnlyCatalog, MCP_ONLY_CATALOGS, REVIEWED_AGENT_BUILDS, stagedEntrypointOf } = await import(dist('runtime', 'trustedAgentStaging.js'));
const { DEFAULT_PROCESS_HOST_LIMITS } = await import(dist('runtime', 'boundedProcessHost.js'));
const gates = await import(pathToFileURL(join(ROOT, 'tests', 'fixtures', 'sw071AcceptanceRecorder.mjs')).href);

const WORK = join(ROOT, '.switchyard-dev', 'cache', 'sw075', 't', `rev-${randomBytes(5).toString('hex')}`);
const TOKEN = `TOK-${randomBytes(24).toString('hex')}`;
const PROJECT = 'project.sw075'; const ORIGIN = `chrome-extension://${'d'.repeat(32)}`; const PLUGIN = 'plugin.sw075'; const OP = 'op.read';
let ledger, authority, coordinator, prov, principalId, repo, issuer, clock = Date.now();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

before(async () => {
  mkdirSync(WORK, { recursive: true }); writeFileSync(join(WORK, '.sw075-owner'), 'x');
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
after(() => { try { ledger?.close(); } catch { /* closed */ } try { if (existsSync(join(WORK, '.sw075-owner'))) rmSync(WORK, { recursive: true, force: true }); } catch { /* retained */ } });

function newRun() {
  clock = Date.now(); // the issuer's injected clock follows real time so that short lifetimes mean what they say
  const k = randomBytes(6).toString('hex');
  const grantId = authority.grantOperation(principalId, PROJECT, PLUGIN, OP, 'read', new Date(Date.now() + 3600e3), true);
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: `req.${k}`, idempotencyKey: `idem.${k}`, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, params: { prompt: 'p' }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
  return { runId, grantId, inv: { projectId: PROJECT, pluginId: PLUGIN, operationId: OP, authorizationGrantId: grantId } };
}
const auditFile = () => join(WORK, `a-${randomBytes(4).toString('hex')}.jsonl`);
const GT = () => ({ relativePath: 'inventory.txt', fileBytes: readFileSync(join(repo, 'inventory.txt')), token: TOKEN });

// ============================== A. REVOCATION SEMANTICS ==============================

test('A1 expiry is exact: checked on every request, no sweep needed; an expired capability never serves content', () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }, { lifetimeMs: 1000 }); assert.ok(i.ok);
  let t = Date.now(); const svc = createProjectReadService({ auditPath: auditFile(), capabilityPath: i.descriptorPath, now: () => t }); assert.ok(svc.ok);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, true);
  t += 5000; // no sweep ran: the descriptor file still exists
  assert.equal(existsSync(i.descriptorPath), true);
  const d = svc.value.call('read_project_text', { path: 'inventory.txt' });
  assert.equal(d.ok, false); assert.equal(d.code, 'CAPABILITY_EXPIRED'); assert.ok(!JSON.stringify(d).includes(TOKEN));
  issuer.revoke(r.runId);
});

test('A2 REVOCATION DURING AN IN-FLIGHT READ: the descriptor removed after the first authorization and before the response is completed yields NO content, and the audit records a DENIED call', () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  let armed = false; let calls = 0;
  const af = auditFile();
  // The service reads the clock once per authorization step; the third reading happens after the file check of the first authorize() and BEFORE the post-read authorize(): removing the
  // descriptor there is a deterministic stand-in for "revoked while the read was in flight".
  const svc = createProjectReadService({ auditPath: af, capabilityPath: i.descriptorPath, now: () => { if (armed && ++calls === 2) rmSync(i.descriptorPath); return Date.now(); } }); assert.ok(svc.ok);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, true, 'control: an unrevoked read is served');
  const r2 = newRun(); const i2 = issuer.issue({ runId: r2.runId, ...r2.inv }); assert.ok(i2.ok);
  armed = false; calls = 0;
  const af2 = auditFile();
  const svc2 = createProjectReadService({ auditPath: af2, capabilityPath: i2.descriptorPath, now: () => { if (armed && ++calls === 2) rmSync(i2.descriptorPath); return Date.now(); } }); assert.ok(svc2.ok);
  armed = true;
  const res = svc2.value.call('read_project_text', { path: 'inventory.txt' });
  assert.equal(res.ok, false); assert.equal(res.code, 'CAPABILITY_REVOKED'); assert.ok(!JSON.stringify(res).includes(TOKEN));
  const a = assessProjectReadAudit({ auditText: readFileSync(af2, 'utf8'), capabilityId: i2.capabilityId, groundTruth: GT(), promptText: 'x' });
  assert.equal(a.allowedReads, 0); assert.equal(a.refusals, 1); assert.equal(a.chainIntact, true); assert.notEqual(a.verdict, 'TOOL_PROVEN');
  issuer.revoke(r.runId); issuer.revoke(r2.runId);
});

test('A3 in-flight expiry: a capability that expires while a read is in flight yields no content', () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }, { lifetimeMs: 1000 }); assert.ok(i.ok);
  let t = Date.now(); let n = 0;
  const svc = createProjectReadService({ auditPath: auditFile(), capabilityPath: i.descriptorPath, now: () => { n += 1; if (n === 3) t += 60_000; return t; } }); assert.ok(svc.ok);
  n = 0;
  const res = svc.value.call('read_project_text', { path: 'inventory.txt' });
  assert.equal(res.ok, false); assert.match(res.code, /^CAPABILITY_(EXPIRED|INVALID)$/); assert.ok(!JSON.stringify(res).includes(TOKEN));
  issuer.revoke(r.runId);
});

test('A4 replaced capability records never serve: modified bytes, a different valid descriptor, and an empty file all fail the pinned digest', () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  const svc = createProjectReadService({ auditPath: auditFile(), capabilityPath: i.descriptorPath }); assert.ok(svc.ok);
  const original = readFileSync(i.descriptorPath, 'utf8');
  const other = newRun(); const j = issuer.issue({ runId: other.runId, ...other.inv }); assert.ok(j.ok);
  for (const replacement of [original + ' ', original.replace('"auditRequired":true', '"auditRequired":false'), readFileSync(j.descriptorPath, 'utf8'), '']) {
    rmSync(i.descriptorPath, { force: true }); writeFileSync(i.descriptorPath, replacement);
    const x = svc.value.call('read_project_text', { path: 'inventory.txt' });
    assert.equal(x.ok, false); assert.equal(x.code, 'CAPABILITY_REVOKED'); assert.ok(!JSON.stringify(x).includes(TOKEN));
  }
  rmSync(i.descriptorPath, { force: true }); writeFileSync(i.descriptorPath, original); // restoring the exact bytes restores the authorization it denoted (digest equality, nothing more)
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, true);
  issuer.revoke(r.runId); issuer.revoke(other.runId);
});

test('A5 ADAPTER RESTART: a restarted adapter cannot start on a removed descriptor, and the audit chain of a surviving descriptor continues intact', () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  const af = auditFile();
  const s1 = createProjectReadService({ auditPath: af, capabilityPath: i.descriptorPath }); assert.ok(s1.ok);
  assert.equal(s1.value.call('read_project_text', { path: 'inventory.txt' }).ok, true);
  const s2 = createProjectReadService({ auditPath: af, capabilityPath: i.descriptorPath }); assert.ok(s2.ok, 'restart on a live descriptor');
  assert.equal(s2.value.call('read_project_text', { path: 'inventory.txt' }).ok, true);
  const a = assessProjectReadAudit({ auditText: readFileSync(af, 'utf8'), capabilityId: i.capabilityId, groundTruth: GT(), promptText: 'x' });
  assert.equal(a.chainIntact, true); assert.equal(a.allowedReads, 2);
  issuer.revoke(r.runId);
  const s3 = createProjectReadService({ auditPath: af, capabilityPath: i.descriptorPath });
  assert.equal(s3.ok, false, 'a restart after revocation must not start');
  assert.equal(s1.value.call('read_project_text', { path: 'inventory.txt' }).code, 'CAPABILITY_REVOKED');
});

test('A6 DAEMON RESTART: capability descriptors left by a previous daemon incarnation are purged when the new issuer starts, and the old adapters are then denied', () => {
  const grants = join(WORK, 'grants-restart');
  let cur = createProjectReadIssuer({ ledger, authority, grantsDir: grants, now: () => clock });
  assert.equal(cur.orphansPurged, 0);
  const r = newRun(); const i = cur.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  const svc = createProjectReadService({ auditPath: auditFile(), capabilityPath: i.descriptorPath }); assert.ok(svc.ok);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, true);
  // "daemon restart": the previous issuer object (and its in-memory active map) is gone; a new one starts on the same directory
  writeFileSync(join(grants, 'unrelated.txt'), 'not a capability');
  cur = createProjectReadIssuer({ ledger, authority, grantsDir: grants, now: () => clock });
  assert.equal(cur.orphansPurged, 1); assert.equal(existsSync(i.descriptorPath), false); assert.equal(existsSync(join(grants, 'unrelated.txt')), true, 'only capability descriptors are purged');
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).code, 'CAPABILITY_REVOKED');
  assert.equal(cur.activeCount(), 0);
});

test('A7 REVOCATION LATENCY with the production sweep period: a revoked grant stops serving within one period (+ one sweep); requests inside that window are still served (documented)', async () => {
  assert.equal(PROJECT_READ_SWEEP_INTERVAL_MS, 1000);
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  const svc = createProjectReadService({ auditPath: auditFile(), capabilityPath: i.descriptorPath }); assert.ok(svc.ok);
  const timer = setInterval(() => issuer.sweep(), PROJECT_READ_SWEEP_INTERVAL_MS);
  try {
    await sleep(Math.floor(Math.random() * PROJECT_READ_SWEEP_INTERVAL_MS)); // revocation lands at an arbitrary phase of the sweep timer
    const t0 = Date.now();
    for (const g of ledger.findGrants(principalId, PROJECT, PLUGIN, OP)) authority.revokeGrant(g.grantId);
    let servedInWindow = 0; let t1 = 0;
    while (Date.now() - t0 < 4000) {
      const x = svc.value.call('read_project_text', { path: 'inventory.txt' });
      if (x.ok) servedInWindow += 1; else { assert.equal(x.code, 'CAPABILITY_REVOKED'); t1 = Date.now(); break; }
      await sleep(20);
    }
    assert.ok(t1 > 0, 'revocation was never observed');
    const latency = t1 - t0;
    assert.ok(latency <= PROJECT_READ_SWEEP_INTERVAL_MS + 400, `latency ${latency} ms exceeds one sweep period plus processing`);
    writeFileSync(join(ROOT, '.switchyard-dev', 'cache', 'sw075', 'revocation-latency.json'), JSON.stringify({ measuredMs: latency, sweepPeriodMs: PROJECT_READ_SWEEP_INTERVAL_MS, requestsServedInsideWindow: servedInWindow }, null, 2));
    // after the descriptor is gone nothing is served again
    for (let k = 0; k < 20; k += 1) assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, false);
  } finally { clearInterval(timer); }
});

test('A8 CONCURRENT PROCESSES: with four processes reading in a loop while the descriptor is removed, no call that STARTED after the removal returns content, and every audit chain is intact', async () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  const child = join(WORK, 'reader.mjs');
  writeFileSync(child, `
import { createProjectReadService } from ${JSON.stringify(dist('context', 'projectReadService.js'))};
const [cap, audit, until] = process.argv.slice(2);
const s = createProjectReadService({ capabilityPath: cap, auditPath: audit }); if (!s.ok) { console.log(JSON.stringify({ start: s.code })); process.exit(0); }
while (Date.now() < Number(until)) { const t = Date.now(); const x = s.value.call('read_project_text', { path: 'inventory.txt' }); console.log(JSON.stringify({ t, ok: x.ok, code: x.ok ? null : x.code, leak: JSON.stringify(x).includes(${JSON.stringify(TOKEN)}) && !x.ok })); }
`);
  const until = Date.now() + 2500;
  const audits = [0, 1, 2, 3].map(() => auditFile());
  const procs = audits.map((a) => { const c = spawn(process.execPath, [child, i.descriptorPath, a, String(until)], { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] }); let out = ''; c.stdout.on('data', (d) => { out += d; }); return new Promise((res) => c.on('exit', () => res(out))); });
  await sleep(900); const tDel = Date.now(); rmSync(i.descriptorPath);
  const outs = (await Promise.all(procs)).map((o) => o.split('\n').filter(Boolean).map((l) => JSON.parse(l)));
  let before = 0; let after = 0;
  for (const rows of outs) for (const x of rows) {
    if (x.start) continue;
    assert.equal(x.leak, false);
    if (x.t > tDel + 50) { after += 1; assert.equal(x.ok, false, 'a call started after the removal returned content'); } else if (x.ok) before += 1;
  }
  assert.ok(before > 0 && after > 0, `before=${before} after=${after}`);
  for (const a of audits) { const ev = assessProjectReadAudit({ auditText: readFileSync(a, 'utf8'), capabilityId: i.capabilityId, groundTruth: GT(), promptText: 'x' }); assert.equal(ev.chainIntact, true); }
});

test('A9 AUDIT-STORE FAILURE MID-RUN: when the audit record cannot be written no content is returned, and an unrelated later success is impossible without the audit', () => {
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.ok(i.ok);
  const dir = join(WORK, `audit-${randomBytes(3).toString('hex')}`); mkdirSync(dir);
  const af = join(dir, 'x.audit.jsonl');
  const svc = createProjectReadService({ auditPath: af, capabilityPath: i.descriptorPath }); assert.ok(svc.ok);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, true);
  rmSync(dir, { recursive: true, force: true }); // the audit store disappears
  const x = svc.value.call('read_project_text', { path: 'inventory.txt' });
  assert.equal(x.ok, false); assert.equal(x.code, 'READ_FAILED'); assert.ok(!JSON.stringify(x).includes(TOKEN));
  issuer.revoke(r.runId);
});

// ============================== B. CAPABILITY-SPECIFIC READINESS ==============================

const FULL = { toolSurfaceExact: true, shellUnavailable: true, viewImageUnavailable: true, applyPatchUnavailable: true, refusalsAudited: true, duplicateExecutionPrevented: true, builtinProjectReadsClosed: true, endToEndProven: true, mcpRuntime: 'RUNTIME_VERIFIED_SCRIPTED' };
const mcpCtx = { nodeExecutable: process.execPath, serverScript: join(ROOT, '.switchyard-data', 'mcp-adapter', 'x', 'localProjectReadServer.mjs'), modelCatalog: join(ROOT, '.switchyard-data', 'mcp-adapter', 'c', 'models.json') };
const prodArgv = () => PRODUCTION_PROFILES['codex-exec-readonly-stdin'].buildArgs([], { mcp: mcpCtx });
const goodScope = { ok: true, violations: [] };

test('B1 the production profile argv carries the exact reviewed tool surface, fits the process-host limits, and the disabled-feature list does not drift', () => {
  const argv = prodArgv();
  assert.deepEqual(gates.toolSurfaceDefects(argv), []);
  assert.deepEqual([...gates.REQUIRED_DISABLED_FEATURES].sort(), [...CODEX_MCP_ONLY_DISABLED_FEATURES].sort(), 'the gate and the driver must list the same features');
  assert.equal(CODEX_MCP_ONLY_MODEL, 'gpt-6.1-sol'); // the reviewed compatibility selection (SW-077); gpt-5.5 is UNSUPPORTED for ChatGPT authentication
  assert.ok(argv.length <= DEFAULT_PROCESS_HOST_LIMITS.maxArguments, `argv ${argv.length} entries`);
  assert.ok(Buffer.byteLength(argv.join('\0')) < DEFAULT_PROCESS_HOST_LIMITS.maxArgvBytes);
  const dev = DEV_SMOKE_PROFILES['codex-exec-mock-provider-mcp-stdin'].buildArgs([], { mcp: mcpCtx, devMockResponsesPort: 45678 });
  assert.deepEqual(gates.toolSurfaceDefects(dev), [], 'the scripted-endpoint profile exercises the same surface as production');
  assert.ok(dev.length <= DEFAULT_PROCESS_HOST_LIMITS.maxArguments);
});

test('B2 tool-surface defects are detected one by one (each removal of a reviewed setting is a refusal)', () => {
  const argv = prodArgv();
  const drop = (pred) => { const out = []; for (let k = 0; k < argv.length; k += 1) { if (argv[k] === '-c' && pred(argv[k + 1])) { k += 1; continue; } out.push(argv[k]); } return out; };
  for (const [name, pred] of [['model', (c) => c.startsWith('model=')], ['web_search', (c) => c.startsWith('web_search=')], ['project_doc', (c) => c.startsWith('project_doc_max_bytes=')], ['skills', (c) => c.startsWith('skills=')], ['catalog', (c) => c.startsWith('model_catalog_json=')], ['features', (c) => c.startsWith('features=')]])
    assert.ok(gates.toolSurfaceDefects(drop(pred)).length >= 1, name);
  const flipped = argv.map((a) => a.replace('view_image=false', 'view_image=true'));
  assert.ok(gates.toolSurfaceDefects(flipped).some((d) => /view_image|enabled/.test(d)));
  const missing = argv.map((a) => a.replace('shell_tool=false,', ''));
  assert.ok(gates.toolSurfaceDefects(missing).some((d) => /shell_tool/.test(d)));
});

test('B3 capability-specific outcomes are independent: MCP can be VERIFIED while SHELL stays BLOCKED and the model-backed capability stays NOT_VERIFIED', () => {
  const rd = gates.buildCapabilityReadiness({ evidence: FULL, now: () => new Date(0) });
  assert.deepEqual([rd.capabilities.SHELL_INSPECTION.status, rd.capabilities.MCP_READ_ONLY_INSPECTION.status, rd.capabilities.MODEL_MCP_EXECUTION.status], ['BLOCKED', 'VERIFIED', 'NOT_VERIFIED']);
  assert.match(rd.capabilities.MCP_READ_ONLY_INSPECTION.directOsReadOfWholeProject, /REMAINS/);
  for (const k of Object.keys(FULL)) { const e = { ...FULL, [k]: k === 'mcpRuntime' ? 'NOT_VERIFIED' : false }; assert.equal(gates.buildCapabilityReadiness({ evidence: e }).capabilities.MCP_READ_ONLY_INSPECTION.status, 'NOT_VERIFIED', k); }
  assert.equal(gates.buildCapabilityReadiness({ evidence: undefined }).capabilities.MCP_READ_ONLY_INSPECTION.status, 'NOT_VERIFIED');
});

test('B4 the model-run gate authorizes only the explicitly reviewed MCP profile; the old shell pathway stays refused', () => {
  const rd = gates.buildCapabilityReadiness({ evidence: FULL });
  const argv = prodArgv();
  const base = { readiness: rd, argv, scope: goodScope };
  // SW-077: a model-backed run additionally needs the run-scoped-view / provider-rejection / model-selection evidence; the SW-075-era record does not qualify
  const rdv = gates.buildCapabilityReadiness({ evidence: { ...FULL, projectViewConfinement: true, providerRejectionHandled: true, modelSelectionReviewed: true }, extraKeys: [...gates.VIEW_MODE_EVIDENCE_KEYS] });
  const baseV = { readiness: rdv, argv, scope: goodScope };
  assert.ok(gates.capabilityRunGate({ ...base, capability: 'MODEL_MCP_EXECUTION', freshUserAuthorization: 'user-authorized-2026-11-09-run-1' }).reasons.some((x) => /predates SW-077/.test(x)));
  assert.deepEqual(gates.capabilityRunGate({ ...base, capability: 'MCP_READ_ONLY_INSPECTION' }), { allowed: true, capability: 'MCP_READ_ONLY_INSPECTION', reasons: [] });
  // the shell pathway: MCP readiness never opens it, whatever else is true
  const sh = gates.capabilityRunGate({ ...base, capability: 'SHELL_INSPECTION', legacyShellGate: { allowed: true } });
  assert.equal(sh.allowed, false); assert.ok(sh.reasons.some((x) => /SHELL_INSPECTION is BLOCKED/.test(x)));
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'SHELL_INSPECTION' }).allowed, false);
  // a model-backed run additionally needs a fresh authorization supplied by the caller
  const noAuth = gates.capabilityRunGate({ ...baseV, capability: 'MODEL_MCP_EXECUTION' });
  assert.equal(noAuth.allowed, false); assert.ok(noAuth.reasons.some((x) => /fresh user authorization/.test(x)));
  assert.equal(gates.capabilityRunGate({ ...baseV, capability: 'MODEL_MCP_EXECUTION', freshUserAuthorization: 'x' }).allowed, false, 'a stub authorization is not an authorization');
  assert.equal(gates.capabilityRunGate({ ...baseV, capability: 'MODEL_MCP_EXECUTION', freshUserAuthorization: 'user-authorized-2026-11-09-run-1' }).allowed, true);
  // one invocation per authorization, no automatic retry
  const done = structuredClone(rdv); done.capabilities.MODEL_MCP_EXECUTION.status = 'VERIFIED';
  assert.equal(gates.capabilityRunGate({ readiness: done, argv, scope: goodScope, capability: 'MODEL_MCP_EXECUTION', freshUserAuthorization: 'user-authorized-2026-11-09-run-2' }).allowed, false);
  // weakening anything closes the gate
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'MCP_READ_ONLY_INSPECTION', argv: argv.filter((a) => !a.startsWith('web_search=')).filter((a, k, arr) => !(a === '-c' && arr[k + 1] === undefined)) }).allowed, false);
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'MCP_READ_ONLY_INSPECTION', argv: [...argv, '-c', 'sandbox_mode="danger-full-access"'] }).allowed, false);
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'MCP_READ_ONLY_INSPECTION', scope: { ok: false, violations: ['policy-withheld file present: .env'] } }).allowed, false);
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'MCP_READ_ONLY_INSPECTION', readiness: gates.buildCapabilityReadiness({ evidence: { ...FULL, applyPatchUnavailable: false } }) }).allowed, false);
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'NOT_A_CAPABILITY' }).allowed, false);
  // a hand-edited VERIFIED status without the evidence does not open the gate
  const forged = structuredClone(rd); forged.capabilities.MCP_READ_ONLY_INSPECTION.evidence = {};
  assert.equal(gates.capabilityRunGate({ ...base, capability: 'MCP_READ_ONLY_INSPECTION', readiness: forged }).allowed, false);
});

// ============================== C. ACCEPTANCE SCOPE AND CATALOGUE ==============================

function scopeRepo(name, setup) {
  const d = join(WORK, 'scope', name); rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true });
  execFileSync('git', ['-C', d, 'init', '-q'], { windowsHide: true }); setup?.(d); return d;
}
const assess = (repoPath, base = join(WORK, 'scope')) => gates.assessDisposableAcceptanceScope({ repo: repoPath, allowedBase: base, validatePath: (p) => validateRelativePath(p, { allowRoot: false }) });

test('C1 acceptance scope: a clean disposable repository passes and states the residual claim; every kind of non-disposable content is refused', () => {
  const ok = scopeRepo('ok', (d) => writeFileSync(join(d, 'inventory.txt'), `item: a quantity: 3\nunique token: ${TOKEN}\n`));
  const a = assess(ok); assert.equal(a.ok, true, a.violations.join(';')); assert.match(a.claim, /API_ENFORCED_ONLY/); assert.match(a.claim, /READ_THIS_REPOSITORY_DIRECTLY/);
  const bad = {
    'dotenv': (d) => writeFileSync(join(d, '.env'), 'A=1'),
    'npmrc': (d) => writeFileSync(join(d, '.npmrc'), '//registry:_authToken=x'),
    'private key file': (d) => writeFileSync(join(d, 'id_rsa'), 'x'),
    'pem': (d) => writeFileSync(join(d, 'a.pem'), 'x'),
    'secret-shaped content': (d) => writeFileSync(join(d, 'notes.txt'), '-----BEGIN RSA PRIVATE KEY-----\nabc'),
    'password assignment': (d) => writeFileSync(join(d, 'notes.txt'), 'password = hunter2'),
    'remote configured': (d) => appendFileSync(join(d, '.git', 'config'), '\n[remote "origin"]\n\turl = https://github.com/x/y.git\n'),
    'credentials in remote url': (d) => appendFileSync(join(d, '.git', 'config'), '\n[remote "o"]\n\turl = https://user:pw@example.com/x.git\n'),
    'credential helper': (d) => appendFileSync(join(d, '.git', 'config'), '\n[credential]\n\thelper = store\n'),
    'private directory': (d) => { mkdirSync(join(d, '.ssh')); writeFileSync(join(d, '.ssh', 'x'), 'x'); },
    'nested repository': (d) => { mkdirSync(join(d, 'inner', '.git'), { recursive: true }); writeFileSync(join(d, 'inner', 'f.txt'), 'x'); },
    'too many files': (d) => { for (let k = 0; k < 70; k += 1) writeFileSync(join(d, `f${k}.txt`), 'x'); },
  };
  for (const [name, setup] of Object.entries(bad)) { const r = assess(scopeRepo('bad-' + name.replace(/\W/g, '_'), setup)); assert.equal(r.ok, false, name); assert.ok(r.violations.length >= 1, name); }
  assert.equal(assess(ok, join(WORK, 'elsewhere')).ok, false, 'a repository outside the disposable base is refused');
  assert.equal(assess(ROOT, join(ROOT, '.switchyard-dev')).ok, false, 'the application repository itself is never a disposable acceptance scope');
  const link = scopeRepo('link', (d) => { mkdirSync(join(WORK, 'scope-target'), { recursive: true }); try { symlinkSync(join(WORK, 'scope-target'), join(d, 'lnk'), 'junction'); } catch { /* privilege */ } });
  if (existsSync(join(link, 'lnk'))) assert.equal(assess(link).ok, false, 'a junction is refused');
});

test('C2 the reviewed MCP-only catalogue: derived from the pinned Codex\'s own entry with exactly one change; any other input is refused', () => {
  const slug = CODEX_MCP_ONLY_MODEL; const review = MCP_ONLY_CATALOGS[slug];
  assert.throws(() => deriveMcpOnlyCatalog('not json', slug), /CATALOG_UNREVIEWED/);
  assert.throws(() => deriveMcpOnlyCatalog(JSON.stringify({ models: [] }), slug), /CATALOG_UNREVIEWED/);
  assert.throws(() => deriveMcpOnlyCatalog(JSON.stringify({ models: [{ slug, apply_patch_tool_type: 'freeform' }] }), slug), /CATALOG_UNREVIEWED/, 'an unreviewed entry (digest mismatch) is refused');
  assert.throws(() => deriveMcpOnlyCatalog(JSON.stringify({ models: [{ slug: 'gpt-5.5' }] }), 'gpt-5.5'), /CATALOG_UNREVIEWED/, 'a slug without a review is refused');
  const codex = stagedEntrypointOf(join(ROOT, '.switchyard-data', 'agents'), REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64']);
  if (!existsSync(codex)) return;
  const home = join(WORK, 'catalog-home'); mkdirSync(home, { recursive: true });
  const out = execFileSync(codex, ['debug', 'models'], { env: { SystemRoot: process.env.SystemRoot, CODEX_HOME: home }, windowsHide: true, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] }).toString('utf8');
  const text = deriveMcpOnlyCatalog(out, slug);
  assert.equal(createHash('sha256').update(text).digest('hex'), review.sha256);
  const entry = JSON.parse(text).models; assert.equal(entry.length, 1); assert.equal(entry[0].slug, slug); assert.equal(entry[0].apply_patch_tool_type, null);
  const original = JSON.parse(out).models.find((m) => m.slug === slug);
  const diff = Object.keys(original).filter((k) => JSON.stringify(original[k]) !== JSON.stringify(entry[0][k])).sort();
  assert.deepEqual(diff, Object.keys(review.overrides).sort(), 'exactly the reviewed fields differ from the vendor entry');
});
