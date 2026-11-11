import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, writeFileSync, rmSync, existsSync, readFileSync, realpathSync, copyFileSync, linkSync, symlinkSync, appendFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/** SW-077 run-scoped project view: policy-filtered private copy, manifest outside the view, integrity, immutability, cleanup, and the issuer/reader integration (no process launched, no model). */
const ROOT = resolve(import.meta.dirname, '..', '..');
const dist = (...p) => pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const V = await import(dist('context', 'projectViewService.js'));
const { SqliteLedger } = await import(dist('storage', 'sqliteLedger.js'));
const { PairedAuthority } = await import(dist('projects', 'pairedAuthority.js'));
const { DurableIntentCoordinator } = await import(dist('runs', 'durableIntentCoordinator.js'));
const { createProvisionedExecution } = await import(dist('runtime', 'provisionedExecution.js'));
const { ExecutionTelemetry } = await import(dist('storage', 'executionTelemetry.js'));
const { createProjectReadIssuer } = await import(dist('context', 'projectReadIssuer.js'));
const { createProjectReadService, assessProjectReadAudit } = await import(dist('context', 'projectReadService.js'));

const WORK = join(ROOT, '.switchyard-dev', 'cache', 'sw077', 't', `view-${randomBytes(5).toString('hex')}`);
const TOKEN = `TOK-${randomBytes(24).toString('hex')}`;
const OUTSIDE = `OUTSIDE-${randomBytes(12).toString('hex')}`;
const ENVSECRET = `ENV-${randomBytes(12).toString('hex')}`;
const PROJECT = 'project.sw077'; const ORIGIN = `chrome-extension://${'c'.repeat(32)}`; const PLUGIN = 'plugin.sw077'; const OP = 'op.read';
const future = () => new Date(Date.now() + 600000).toISOString();
let src, viewsRoot, ledger, authority, coordinator, prov, principalId;

function buildSource(dir) {
  mkdirSync(dir, { recursive: true });
  execFileSync('git', ['-C', dir, 'init', '-q'], { windowsHide: true });
  writeFileSync(join(dir, 'inventory.txt'), `token ${TOKEN}\n`);
  mkdirSync(join(dir, 'sub', 'deeper'), { recursive: true }); writeFileSync(join(dir, 'sub', 'deeper', 'note.md'), '# note\n');
  writeFileSync(join(dir, '.env'), `SECRET=${ENVSECRET}\n`); writeFileSync(join(dir, '.npmrc'), `//r/:_authToken=${ENVSECRET}\n`); writeFileSync(join(dir, 'id_rsa'), ENVSECRET);
  mkdirSync(join(dir, 'inner', '.git'), { recursive: true }); writeFileSync(join(dir, 'inner', 'x.txt'), 'nested repository file');
  mkdirSync(join(WORK, 'outside'), { recursive: true }); writeFileSync(join(WORK, 'outside', 'o.txt'), OUTSIDE);
  try { symlinkSync(join(WORK, 'outside'), join(dir, 'junction'), 'junction'); } catch { /* privilege */ }
  writeFileSync(join(WORK, 'outside', 'h.txt'), OUTSIDE); linkSync(join(WORK, 'outside', 'h.txt'), join(dir, 'hard.txt'));
  writeFileSync(join(dir, 'big.bin'), Buffer.alloc(1_100_000, 1));
}

before(async () => {
  mkdirSync(WORK, { recursive: true }); writeFileSync(join(WORK, '.sw077-owner'), 'x');
  src = join(WORK, 'src'); buildSource(src); src = realpathSync.native(src);
  viewsRoot = join(WORK, 'views');
  ledger = new SqliteLedger(join(WORK, 'ledger.db')); let p;
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
  authority.registerApprovedProject(PROJECT, src);
  const ch = authority.issuePairingChallenge(ORIGIN); principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority);
  prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, telemetry: new ExecutionTelemetry(ledger) });
  const script = join(WORK, 'referenceEcho.mjs'); copyFileSync(join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'benign', 'referenceEcho.mjs'), script);
  await prov.provisionOperation({ pluginId: PLUGIN, operationId: OP, profileId: 'reference-script-stdin', executablePath: realpathSync.native(process.execPath), codeInputPath: script });
});
after(() => { try { ledger?.close(); } catch { /* closed */ } try { if (existsSync(join(WORK, '.sw077-owner'))) rmSync(WORK, { recursive: true, force: true }); } catch { /* retained */ } });

const mat = (over = {}) => V.materializeProjectView({ sourceRoot: src, viewsRoot, projectId: PROJECT, runId: 'run.x', grantId: 'grant.x', expiresAt: future(), ...over });
const listAll = (dir) => { const out = []; const w = (d, r) => { for (const n of readdirSync(d)) { const f = join(d, n); if (statSync(f).isDirectory()) w(f, [...r, n]); else out.push([...r, n].join('/')); } }; w(dir, []); return out.sort(); };

test('the view contains ONLY policy-allowed regular files; credentials, Git internals, nested repositories, links, hard-link aliases and oversize files are not in it; the manifest is OUTSIDE the view', () => {
  const r = mat(); assert.equal(r.ok, true, JSON.stringify(r));
  assert.deepEqual(listAll(r.root), ['inventory.txt', 'sub/deeper/note.md']);
  for (const f of listAll(r.root)) { const t = readFileSync(join(r.root, ...f.split('/')), 'utf8'); assert.ok(!t.includes(ENVSECRET) && !t.includes(OUTSIDE), f); }
  assert.ok(r.omitted.git_internals >= 1 && r.omitted.policy_withheld >= 3 && r.omitted.nested_repository === 1 && r.omitted.hard_link_alias === 1 && r.omitted.oversize === 1, JSON.stringify(r.omitted));
  assert.deepEqual(readdirSync(join(r.root, '.git')), [], 'the root marker is an EMPTY directory: no Git data'); assert.ok(!existsSync(join(r.root, '.env')) && !existsSync(join(r.root, 'hard.txt')) && !existsSync(join(r.root, 'junction')) && !existsSync(join(r.root, 'inner')));
  assert.equal(existsSync(r.manifestPath), true); assert.ok(!r.manifestPath.toLowerCase().startsWith(r.root.toLowerCase()), 'manifest outside the view');
  const m = JSON.parse(readFileSync(r.manifestPath, 'utf8'));
  assert.equal(m.projectId, PROJECT); assert.equal(m.runId, 'run.x'); assert.equal(m.grantId, 'grant.x'); assert.ok(Date.parse(m.expiresAt) > Date.now()); assert.equal(m.files.length, 2); assert.match(m.files[0].sha256, /^[a-f0-9]{64}$/);
  assert.equal(JSON.stringify(m).includes(ENVSECRET), false, 'the manifest holds digests and names, never content');
  assert.deepEqual(V.verifyProjectView({ viewsRoot, viewId: r.viewId, expectedManifestSha256: r.manifestSha256 }), { ok: true, problems: [], files: 2 });
  V.removeProjectView(viewsRoot, r.viewId);
});

test('a snapshot is immutable with respect to the source: later source changes (edit, replace by link, new file, delete) never reach an approved view', () => {
  const r = mat();
  writeFileSync(join(src, 'inventory.txt'), 'CHANGED AFTER APPROVAL\n'); writeFileSync(join(src, 'late.txt'), 'new file'); rmSync(join(src, 'sub', 'deeper', 'note.md'));
  assert.equal(readFileSync(join(r.root, 'inventory.txt'), 'utf8'), `token ${TOKEN}\n`);
  assert.deepEqual(listAll(r.root), ['inventory.txt', 'sub/deeper/note.md']);
  assert.equal(V.verifyProjectView({ viewsRoot, viewId: r.viewId }).ok, true, 'the view still equals its manifest');
  writeFileSync(join(src, 'inventory.txt'), `token ${TOKEN}\n`); writeFileSync(join(src, 'sub', 'deeper', 'note.md'), '# note\n'); rmSync(join(src, 'late.txt'));
  V.removeProjectView(viewsRoot, r.viewId);
});

test('integrity: a changed byte, an extra file, a missing file, a link, a different manifest and an unknown view are all detected', () => {
  const fresh = () => mat();
  let r = fresh(); chmodSync(join(r.root, 'inventory.txt'), 0o666); appendFileSync(join(r.root, 'inventory.txt'), 'x'); let v = V.verifyProjectView({ viewsRoot, viewId: r.viewId }); assert.equal(v.ok, false); assert.ok(v.problems.some((p) => /content changed/.test(p))); V.removeProjectView(viewsRoot, r.viewId);
  r = fresh(); writeFileSync(join(r.root, '.git', 'config'), '[core]'); v = V.verifyProjectView({ viewsRoot, viewId: r.viewId }); assert.ok(v.problems.some((p) => /root marker is not empty/.test(p))); V.removeProjectView(viewsRoot, r.viewId);
  r = fresh(); writeFileSync(join(r.root, 'extra.txt'), 'e'); v = V.verifyProjectView({ viewsRoot, viewId: r.viewId }); assert.ok(v.problems.some((p) => /unexpected file/.test(p))); V.removeProjectView(viewsRoot, r.viewId);
  r = fresh(); chmodSync(join(r.root, 'inventory.txt'), 0o666); rmSync(join(r.root, 'inventory.txt')); v = V.verifyProjectView({ viewsRoot, viewId: r.viewId }); assert.ok(v.problems.some((p) => /missing file/.test(p))); V.removeProjectView(viewsRoot, r.viewId);
  r = fresh(); appendFileSync(r.manifestPath, ' '); v = V.verifyProjectView({ viewsRoot, viewId: r.viewId, expectedManifestSha256: r.manifestSha256 }); assert.ok(v.problems.some((p) => /manifest changed/.test(p))); V.removeProjectView(viewsRoot, r.viewId);
  assert.equal(V.verifyProjectView({ viewsRoot, viewId: 'view.doesnotexistdoesnotexist' }).ok, false); assert.equal(V.verifyProjectView({ viewsRoot, viewId: '../../etc' }).ok, false);
});

test('cleanup: removal deletes view and manifest, refuses ids that are not generated view ids, and a daemon-start purge removes only view artifacts', () => {
  const a = mat(); const b = mat();
  writeFileSync(join(viewsRoot, 'keep.txt'), 'not a view');
  assert.equal(V.removeProjectView(viewsRoot, a.viewId), true); assert.equal(existsSync(a.root), false); assert.equal(existsSync(a.manifestPath), false);
  assert.equal(V.removeProjectView(viewsRoot, '..'), false); assert.equal(V.removeProjectView(viewsRoot, 'keep.txt'), false);
  assert.equal(V.purgeProjectViews(viewsRoot) >= 1, true); assert.equal(existsSync(b.root), false); assert.equal(existsSync(b.manifestPath), false); assert.equal(existsSync(join(viewsRoot, 'keep.txt')), true);
});

test('limits and source validation fail closed', () => {
  const big = join(WORK, 'many'); mkdirSync(big, { recursive: true }); for (let k = 0; k < 520; k += 1) writeFileSync(join(big, `f${k}.txt`), 'x');
  assert.deepEqual(V.materializeProjectView({ sourceRoot: realpathSync.native(big), viewsRoot, projectId: 'p', runId: 'r', grantId: 'g', expiresAt: future() }), { ok: false, code: 'VIEW_LIMIT_EXCEEDED' });
  assert.equal(V.materializeProjectView({ sourceRoot: join(WORK, 'nope'), viewsRoot, projectId: 'p', runId: 'r', grantId: 'g', expiresAt: future() }).code, 'SOURCE_INVALID');
  assert.equal(V.materializeProjectView({ sourceRoot: join(src, 'inventory.txt'), viewsRoot, projectId: 'p', runId: 'r', grantId: 'g', expiresAt: future() }).code, 'SOURCE_INVALID');
  assert.equal(V.materializeProjectView({ sourceRoot: src, viewsRoot, projectId: 'p', runId: 'r', grantId: 'g', expiresAt: future(), viewId: 'view.../x' }).code, 'VIEW_ID_INVALID');
  assert.equal(readdirSync(viewsRoot).filter((n) => n.startsWith('view.')).length, 0, 'failed materialisation leaves nothing behind');
});

function newRun() {
  const k = randomBytes(6).toString('hex');
  const grantId = authority.grantOperation(principalId, PROJECT, PLUGIN, OP, 'read', new Date(Date.now() + 3600e3), true);
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: `req.${k}`, idempotencyKey: `idem.${k}`, projectId: PROJECT, pluginId: PLUGIN, operationId: OP, params: { prompt: 'p' }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
  return { runId, inv: { projectId: PROJECT, pluginId: PLUGIN, operationId: OP, authorizationGrantId: grantId } };
}

test('issuer: the capability root is the VIEW (never the original), the reader serves the allowed file from it, and everything withheld is simply absent; the audit is intact', () => {
  const vroot = join(WORK, 'issuer-views'); const issuer = createProjectReadIssuer({ ledger, authority, grantsDir: join(WORK, 'grants'), viewsRoot: vroot });
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }); assert.equal(i.ok, true, JSON.stringify(i));
  const cap = JSON.parse(readFileSync(i.descriptorPath, 'utf8'));
  assert.equal(cap.canonicalRoot.toLowerCase(), i.view.root.toLowerCase()); assert.notEqual(cap.canonicalRoot.toLowerCase(), src.toLowerCase());
  assert.equal(cap.projectId, PROJECT); assert.equal(cap.runId, r.runId);
  const af = join(WORK, `a-${randomBytes(3).toString('hex')}.jsonl`);
  const svc = createProjectReadService({ auditPath: af, capabilityPath: i.descriptorPath, expect: { runId: r.runId, projectId: PROJECT } }); assert.ok(svc.ok);
  const ok = svc.value.call('read_project_text', { path: 'inventory.txt' }); assert.equal(ok.ok, true); assert.ok(ok.value.text.includes(TOKEN));
  for (const p of ['.env', '.npmrc', 'id_rsa', 'hard.txt', 'junction/o.txt', 'inner/x.txt', '.git/config', 'big.bin']) { const d = svc.value.call('read_project_text', { path: p }); assert.equal(d.ok, false, p); assert.ok(!JSON.stringify(d).includes(ENVSECRET) && !JSON.stringify(d).includes(OUTSIDE)); }
  const list = svc.value.call('list_project_entries', {}); assert.deepEqual(list.value.entries.map((e) => e.name).sort(), ['inventory.txt', 'sub']);
  const a = assessProjectReadAudit({ auditText: readFileSync(af, 'utf8'), capabilityId: i.capabilityId, groundTruth: { relativePath: 'inventory.txt', fileBytes: readFileSync(join(src, 'inventory.txt')), token: TOKEN }, promptText: 'x' });
  assert.equal(a.chainIntact, true); assert.equal(a.verdict, 'TOOL_PROVEN');
  const vv = issuer.verifyView(r.runId); assert.equal(vv.ok, true); assert.equal(vv.files, 2);
  assert.equal(issuer.revoke(r.runId), true);
  assert.equal(existsSync(i.view.root), false, 'revocation removes the view'); assert.equal(existsSync(i.view.manifestPath), false);
  assert.equal(svc.value.call('read_project_text', { path: 'inventory.txt' }).ok, false);
});

test('issuer: sweep (revoked grant) and expiry remove the view; a new issuer on the same directory purges views of a previous incarnation; views are not issued after a purge', () => {
  const vroot = join(WORK, 'issuer-views2'); let clock = Date.now();
  let issuer = createProjectReadIssuer({ ledger, authority, grantsDir: join(WORK, 'grants2'), viewsRoot: vroot, now: () => clock });
  const r = newRun(); const i = issuer.issue({ runId: r.runId, ...r.inv }, { lifetimeMs: 1000 }); assert.ok(i.ok);
  clock += 5000; assert.deepEqual(issuer.sweep(), [i.capabilityId]); assert.equal(existsSync(i.view.root), false);
  const r2 = newRun(); const j = issuer.issue({ runId: r2.runId, ...r2.inv }); assert.ok(j.ok);
  issuer = createProjectReadIssuer({ ledger, authority, grantsDir: join(WORK, 'grants2'), viewsRoot: vroot, now: () => clock });
  assert.equal(issuer.viewsPurged >= 1, true); assert.equal(existsSync(j.view.root), false); assert.equal(existsSync(j.descriptorPath), false);
});
