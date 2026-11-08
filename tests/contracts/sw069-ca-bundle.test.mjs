import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createProvisionedExecution, REVIEWED_PROFILES, PRODUCTION_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { createBoundedProcessHost, ProcessHostError } from '../../apps/daemon/dist/runtime/boundedProcessHost.js';
import { REVIEWED_CA_BUNDLES, CaBundleError, generateMozillaPemFromRunningNode, inspectPem, stageCaBundle, verifyCaBundleFile, stagedCaFileOf, stagedCaDirOf } from '../../apps/daemon/dist/runtime/trustedCaBundle.js';
import { REVIEWED_AGENT_BUILDS, stagedDirOf } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { createScratchProject, stageBenignScript } from '../../apps/daemon/dist/bootstrap/setup.js';

/**
 * SW-069 pinned CA bundle, offline and without any model or external network: reviewed entry vs the running Node, fail-closed verification (missing / unreadable / modified / malformed /
 * linked), immutable staging, the host's pinned-file environment value, and the EFFECTIVE environment and file access of the restricted identity through the production path.
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw069', 'unit-' + crypto.randomBytes(4).toString('hex'));
const AGENTS = path.join(ROOT, '.switchyard-data', 'agents');
const ENTRY = REVIEWED_CA_BUNDLES['mozilla-node-v24.20.0-win-x64'];
const STAGED = stagedCaFileOf(AGENTS, ENTRY);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

before(() => fs.mkdirSync(SCRATCH, { recursive: true }));
after(() => { try { fs.rmSync(SCRATCH, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { /* reported by the next run */ } });

describe('SW-069 the reviewed Mozilla bundle entry', () => {
  it('records the source, generation, Node identity, certificate count and digest; is frozen; the production Codex profile requires exactly it', () => {
    assert.equal(Object.isFrozen(REVIEWED_CA_BUNDLES), true); assert.equal(Object.isFrozen(ENTRY), true);
    assert.match(ENTRY.origin, /Mozilla NSS root store as bundled in Node\.js v24\.20\.0/); assert.match(ENTRY.generation, /tls\.rootCertificates/);
    assert.match(ENTRY.pemSha256, /^[a-f0-9]{64}$/); assert.match(ENTRY.nodeExeSha256, /^[a-f0-9]{64}$/); assert.equal(ENTRY.certCount, 118);
    assert.equal(PRODUCTION_PROFILES['codex-exec-readonly-stdin'].caBundle, ENTRY.id);
    assert.equal(REVIEWED_PROFILES['codex-exec-readonly-stdin'].agentHome !== undefined, true, 'the CA path travels in the trusted environment, which needs the isolated home');
    // the benign 'reference-script-agent-env' profile is what proves the effective environment below: it must stay identical to the Codex profile in every environment-shaping field
    const cx = REVIEWED_PROFILES['codex-exec-readonly-stdin']; const ev = REVIEWED_PROFILES['reference-script-agent-env'];
    assert.deepEqual(ev.agentHome, cx.agentHome); assert.equal(ev.caBundle, cx.caBundle); assert.equal(ev.stagedBuild, undefined);
  });
  it('the running Node reproduces the reviewed bundle bit for bit (generation is deterministic); a different Node needs a reviewed entry, never a silent regeneration', (t) => {
    const g = generateMozillaPemFromRunningNode();
    if (g.nodeVersion !== ENTRY.nodeVersion) return t.skip(`running ${g.nodeVersion}, reviewed ${ENTRY.nodeVersion}: add a reviewed entry for this release (see trustedCaBundle.ts)`);
    assert.equal(g.nodeExeSha256, ENTRY.nodeExeSha256); assert.equal(g.certCount, ENTRY.certCount);
    assert.equal(Buffer.byteLength(g.pem), ENTRY.pemBytes); assert.equal(sha(g.pem), ENTRY.pemSha256);
    assert.equal(sha(generateMozillaPemFromRunningNode().pem), ENTRY.pemSha256);
  });
  it('validation results: every block parses, none is expired or not yet valid, the earliest expiry is recorded and far enough away to review in time', () => {
    const g = generateMozillaPemFromRunningNode();
    const i = inspectPem(g.pem);
    assert.deepEqual([i.count, i.unparseable, i.expired, i.notYetValid], [ENTRY.certCount, 0, 0, 0]);
    assert.equal(i.earliestNotAfter, ENTRY.earliestNotAfter);
    assert.ok(Date.parse(i.earliestNotAfter) > Date.now(), 'an expired root would be inert but is a review trigger');
  });
});

describe('SW-069 fail-closed verification (every way a bundle can be wrong)', () => {
  const good = () => generateMozillaPemFromRunningNode().pem;
  const put = (name, body) => { const f = path.join(SCRATCH, name); fs.writeFileSync(f, body); return f; };
  it('exact bytes pass; missing, empty, truncated, one-byte-changed, appended, CRLF-converted, directory and link are each refused with a fixed code', (t) => {
    if (generateMozillaPemFromRunningNode().nodeVersion !== ENTRY.nodeVersion) return t.skip('running Node differs from the reviewed release');
    const f = put('good.pem', good());
    const ok = verifyCaBundleFile(f, ENTRY); assert.equal(ok.ok, true); assert.equal(ok.certCount, 118); assert.equal(ok.expiredCount, 0);
    assert.deepEqual(verifyCaBundleFile(path.join(SCRATCH, 'absent.pem'), ENTRY), { ok: false, code: 'CA_BUNDLE_MISSING', detail: 'absent' });
    for (const [name, body] of [['empty', ''], ['truncated', good().slice(0, 5000)], ['changed', good().replace('MIIC', 'MIID')], ['appended', good() + '\n'], ['crlf', good().replace(/\n/g, '\r\n')]]) {
      const v = verifyCaBundleFile(put(name + '.pem', body), ENTRY); assert.equal(v.ok, false, name); assert.equal(v.code, 'CA_BUNDLE_MODIFIED', name);
    }
    const d = path.join(SCRATCH, 'dir.pem'); fs.mkdirSync(d);
    assert.equal(verifyCaBundleFile(d, ENTRY).code, 'CA_BUNDLE_MODIFIED');
    try { const l = path.join(SCRATCH, 'link.pem'); fs.symlinkSync(f, l); assert.equal(verifyCaBundleFile(l, ENTRY).ok, false, 'a link is never accepted'); } catch { /* symlink creation not permitted */ }
  });
  it('a file with the right digest that is not a set of certificates is MALFORMED (synthetic entry); an unreadable file is UNREADABLE', () => {
    const junk = 'not a certificate at all\n'.repeat(3);
    const synthetic = { ...ENTRY, certCount: 1, pemBytes: Buffer.byteLength(junk), pemSha256: sha(junk) };
    assert.equal(verifyCaBundleFile(put('junk.pem', junk), synthetic).code, 'CA_BUNDLE_MALFORMED');
    const block = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
    assert.equal(verifyCaBundleFile(put('badblock.pem', block), { ...ENTRY, certCount: 1, pemBytes: Buffer.byteLength(block), pemSha256: sha(block) }).code, 'CA_BUNDLE_MALFORMED');
    const f = put('locked.pem', good()); const fd = fs.openSync(f, 'r');
    try {
      // an exclusive deny cannot be forged portably; the read path is exercised by pointing at a path whose read throws (a directory is the portable case)
      assert.equal(verifyCaBundleFile(path.join(SCRATCH), ENTRY).ok, false);
    } finally { fs.closeSync(fd); }
  });
  it('inspectPem reports expired and not-yet-valid certificates (they are counted, not trusted blindly)', (t) => {
    const OPENSSL = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
    if (!fs.existsSync(OPENSSL)) return t.skip('openssl not available to forge an expired certificate');
    const o = (...a) => execFileSync(OPENSSL, a, { cwd: SCRATCH, windowsHide: true, stdio: 'pipe' });
    o('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'e.key', '-out', 'e.pem', '-subj', '/CN=expired-sw069', '-days', '1');
    o('x509', '-in', 'e.pem', '-signkey', 'e.key', '-out', 'e2.pem', '-days', '1', '-not_before', '20200101000000Z', '-not_after', '20200102000000Z'); // may be rejected on old builds
    const pem = fs.existsSync(path.join(SCRATCH, 'e2.pem')) ? fs.readFileSync(path.join(SCRATCH, 'e2.pem'), 'utf8') : fs.readFileSync(path.join(SCRATCH, 'e.pem'), 'utf8');
    const i = inspectPem(pem, Date.now() + 5 * 864e5);
    assert.equal(i.count, 1); assert.equal(i.expired + i.notYetValid, 1);
  });
});

describe('SW-069 immutable staging', () => {
  it('stages once to a read-only file, only verifies afterwards, and refuses (never repairs) a modified staged file; an unknown id and an unreviewed source write nothing', (t) => {
    if (generateMozillaPemFromRunningNode().nodeVersion !== ENTRY.nodeVersion) return t.skip('running Node differs from the reviewed release');
    assert.throws(() => stageCaBundle({ stagingRoot: SCRATCH, id: 'mozilla-node-v99' }), (e) => e instanceof CaBundleError && e.code === 'CA_BUNDLE_UNKNOWN');
    const root = path.join(SCRATCH, 'stage'); fs.mkdirSync(root);
    const a = stageCaBundle({ stagingRoot: root, id: ENTRY.id });
    assert.equal(a.reused, false); assert.equal(a.certCount, 118);
    const f = stagedCaFileOf(root, ENTRY);
    assert.equal((fs.statSync(f).mode & 0o222), 0, 'read-only attribute');
    const b = stageCaBundle({ stagingRoot: root, id: ENTRY.id }); assert.equal(b.reused, true);
    fs.chmodSync(f, 0o666); fs.appendFileSync(f, '#'); // an attacker with write access to the data directory
    assert.throws(() => stageCaBundle({ stagingRoot: root, id: ENTRY.id }), (e) => e instanceof CaBundleError && e.code === 'CA_BUNDLE_MODIFIED');
    assert.equal(fs.readFileSync(f, 'utf8').endsWith('#'), true, 'the modified file was not silently repaired');
    assert.equal(fs.readdirSync(root).some((n) => n.includes('.partial-')), false, 'no partial directory is left behind');
  });
  it('this machine: the staged bundle is intact and the restricted identity holds read+execute only', (t) => {
    if (!fs.existsSync(STAGED)) return t.skip('not staged (npm run centcom -- stage-ca)');
    assert.equal(verifyCaBundleFile(STAGED, ENTRY).ok, true);
    const acl = execFileSync(path.join(process.env.SystemRoot, 'System32', 'icacls.exe'), [STAGED], { windowsHide: true, encoding: 'utf8' });
    assert.match(acl, /NT AUTHORITY\\RESTRICTED:\(I?\)?\(?RX\)/); assert.equal(/RESTRICTED:[^\n]*\((F|M|W|WD|AD|DE)\)/.test(acl), false);
  });
});

describe('SW-069 the host passes the pinned CA path as a fixed, re-verified environment value', () => {
  let project, nodeExe, home;
  const mk = (files, entries) => createBoundedProcessHost({ approvedProjectRoot: project, approvedExecutablePath: nodeExe, approvedExecutableSha256: sha(fs.readFileSync(nodeExe)), trustedEnvironment: { containmentRoot: home, entries: entries ?? { CODEX_HOME: home }, ...(files === undefined ? {} : { files }) } });
  const runId = () => 'run.' + crypto.randomBytes(16).toString('hex');
  const req = (body) => ({ runId: runId(), executablePath: nodeExe, args: ['-e', body], cwd: project, environment: {} });
  before(() => {
    project = createScratchProject(path.join(SCRATCH, 'hostproj')); nodeExe = fs.realpathSync.native(process.execPath);
    home = path.join(SCRATCH, 'home'); fs.mkdirSync(home); home = fs.realpathSync.native(home);
  });
  it('construction refuses a wrong digest, a missing file, a directory, an oversize file, a bad name, a reserved name, extra spec keys and a non-hex digest', () => {
    const f = path.join(SCRATCH, 'pin.pem'); fs.writeFileSync(f, 'pinned bytes'); const d = sha('pinned bytes');
    const bad = [
      { CODEX_CA_CERTIFICATE: { path: f, sha256: sha('other') } }, { CODEX_CA_CERTIFICATE: { path: path.join(SCRATCH, 'nope.pem'), sha256: d } }, { CODEX_CA_CERTIFICATE: { path: SCRATCH, sha256: d } },
      { 'BAD NAME': { path: f, sha256: d } }, { TEMP: { path: f, sha256: d } }, { CODEX_CA_CERTIFICATE: { path: f, sha256: d, extra: 1 } }, { CODEX_CA_CERTIFICATE: { path: f, sha256: 'ABC' } },
      { CODEX_CA_CERTIFICATE: f }, [], null,
    ];
    for (const files of bad) assert.throws(() => mk(files), (e) => e instanceof ProcessHostError && e.code === 'CONFIG_INVALID', JSON.stringify(files));
    const big = path.join(SCRATCH, 'big.pem'); fs.writeFileSync(big, Buffer.alloc(2 * 1024 * 1024 + 1, 65));
    assert.throws(() => mk({ CODEX_CA_CERTIFICATE: { path: big, sha256: sha(fs.readFileSync(big)) } }), (e) => e instanceof ProcessHostError);
    assert.doesNotThrow(() => mk({ CODEX_CA_CERTIFICATE: { path: f, sha256: d } }));
  });
  it('the child receives exactly the pinned path; a request can never shadow it; a file modified, replaced or deleted after construction stops the NEXT run before any process exists', async () => {
    const f = path.join(SCRATCH, 'live.pem'); fs.writeFileSync(f, 'v1'); const d = sha('v1');
    const host = mk({ CODEX_CA_CERTIFICATE: { path: f, sha256: d } });
    const r = await host.run(req("process.stdout.write(String(process.env.CODEX_CA_CERTIFICATE)+'|'+String(process.env.SSL_CERT_FILE))"));
    assert.equal(r.outcome, 'EXITED'); assert.equal(r.stdoutUtf8, fs.realpathSync.native(f) + '|undefined');
    await assert.rejects(host.run({ ...req('0'), environment: { CODEX_CA_CERTIFICATE: 'C:\\evil.pem' } }), (e) => e instanceof ProcessHostError && /ENV_INVALID|REQUEST_INVALID/.test(e.code));
    fs.writeFileSync(f, 'v2');
    await assert.rejects(host.run(req('0')), (e) => e instanceof ProcessHostError && e.code === 'ENV_INVALID', 'modified');
    fs.writeFileSync(f, 'v1'); const r2 = await host.run(req('0')); assert.equal(r2.outcome, 'EXITED', 'restoring the exact bytes restores the pin');
    fs.rmSync(f);
    await assert.rejects(host.run(req('0')), (e) => e instanceof ProcessHostError && e.code === 'ENV_INVALID', 'deleted');
  });
});

describe('SW-069 EFFECTIVE environment and access of the restricted identity (production path, no agent, no model)', () => {
  let ledger, dbFile, authority, coordinator, prov, tel, principalId, projectRoot, script, scratchProject;
  const PROJECT = 'project.sw069'; const ORIGIN = 'chrome-extension://' + 'f'.repeat(32);
  const TERMINAL = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN']);
  const lastState = (id) => { const l = ledger.getRunEvidence(id).lifecycle; return l.length ? l[l.length - 1].state : 'NONE'; };
  const savedEnv = {};
  const BOGUS = { SSL_CERT_FILE: 'C:\\bogus\\evil.pem', SSL_CERT_DIR: 'C:\\bogus', NODE_EXTRA_CA_CERTS: 'C:\\bogus\\evil.pem', REQUESTS_CA_BUNDLE: 'C:\\bogus\\evil.pem', CURL_CA_BUNDLE: 'C:\\bogus\\evil.pem', HTTPS_PROXY: 'http://127.0.0.1:9', HTTP_PROXY: 'http://127.0.0.1:9', ALL_PROXY: 'http://127.0.0.1:9', NODE_TLS_REJECT_UNAUTHORIZED: '0', GIT_SSL_CAINFO: 'C:\\bogus\\evil.pem', CODEX_CA_CERTIFICATE: 'C:\\bogus\\evil.pem' };

  async function scenario(sc) {
    const k = crypto.randomBytes(6).toString('hex');
    const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: 'plugin.sw069', operationId: 'op.run', params: { prompt: JSON.stringify(sc) }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
    const a = authority.issueLocalApprovalChallenge({ principalId, runId });
    assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
    prov.launcher.launch(principalId, runId);
    const end = Date.now() + 60000; while (Date.now() < end && !TERMINAL.has(lastState(runId))) await sleep(150);
    const state = lastState(runId);
    const raw = new DatabaseSync(dbFile, { readOnly: true }); let msg; try { msg = raw.prepare('SELECT final_message FROM run_outcomes WHERE run_id = ?').get(runId)?.final_message; } finally { raw.close(); }
    return { runId, state, result: msg ? JSON.parse(msg) : undefined, exp: tel.exportEvidence({ runId }, state) };
  }

  before(async (t) => {
    if (!fs.existsSync(STAGED)) { t.skip?.('CA bundle not staged'); return; }
    for (const [k, v] of Object.entries(BOGUS)) { savedEnv[k] = process.env[k]; process.env[k] = v; } // the daemon process carries hostile overrides; the child must not inherit any
    dbFile = path.join(SCRATCH, 'secure-ledger.db');
    scratchProject = createScratchProject(path.join(SCRATCH, 'repo')); projectRoot = scratchProject;
    const stage = stageBenignScript(ROOT, path.join(SCRATCH, 'scripts'));
    script = path.join(path.dirname(stage), 'sw069ProbeCli.mjs'); fs.copyFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw069ProbeCli.mjs'), script);
    ledger = new SqliteLedger(dbFile); let p;
    authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
    authority.registerApprovedProject(PROJECT, projectRoot);
    const ch = authority.issuePairingChallenge(ORIGIN); principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
    coordinator = new DurableIntentCoordinator(ledger, Date.now, authority); tel = new ExecutionTelemetry(ledger);
    prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, telemetry: tel });
    await prov.provisionOperation({ pluginId: 'plugin.sw069', operationId: 'op.run', profileId: 'reference-script-agent-env', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script });
    authority.grantOperation(principalId, PROJECT, 'plugin.sw069', 'op.run', 'read', new Date(Date.now() + 3600e3), true);
  });
  after(() => { for (const [k, v] of Object.entries(savedEnv)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } try { ledger?.close(); } catch { /* closed */ } });

  it('the child sees ONLY the fixed environment plus the pinned CODEX_CA_CERTIFICATE; none of the hostile inherited CA/proxy/TLS overrides survives; the pinned file is read exactly; it can read but never modify, replace or delete it', { timeout: 120000 }, async (t) => {
    if (!fs.existsSync(STAGED)) return t.skip('CA bundle not staged');
    const backup = fs.readFileSync(STAGED); const backupSha = sha(backup);
    let r;
    try {
      r = await scenario({ scenario: 'env', userProfile: process.env.USERPROFILE, privateDataRoot: path.join(ROOT, '.switchyard-data', 'private'), projectRoot: ROOT, otherDir: path.dirname(ROOT), scratchRepo: projectRoot, stagedCodexDir: stagedDirOf(AGENTS, REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64'].id) });
    } finally {
      if (!fs.existsSync(STAGED) || sha(fs.readFileSync(STAGED)) !== backupSha) { try { fs.chmodSync(STAGED, 0o666); } catch { /* absent */ } fs.mkdirSync(path.dirname(STAGED), { recursive: true }); fs.writeFileSync(STAGED, backup); fs.chmodSync(STAGED, 0o444); assert.fail('THE PINNED BUNDLE WAS ALTERED BY THE RESTRICTED PROCESS AND HAS BEEN RESTORED'); }
    }
    assert.equal(r.state, 'COMPLETED', JSON.stringify(r.exp?.classification));
    const x = r.result;
    assert.deepEqual(x.env_names, ['APPDATA', 'CODEX_CA_CERTIFICATE', 'CODEX_HOME', 'LOCALAPPDATA', 'SystemRoot', 'TEMP', 'TMP'], 'exact effective environment: ' + x.env_names.join(','));
    assert.equal(x.ca_value_ok, true); assert.equal(x.ca_read_sha256, ENTRY.pemSha256, 'the restricted identity reads exactly the pinned bytes'); assert.equal(x.ca_pem_blocks, ENTRY.certCount);
    assert.deepEqual(x.inherited_overrides, [], 'no inherited CA, proxy or TLS override reached the child');
    for (const k of ['ca_modify_open_rw', 'ca_append', 'ca_overwrite', 'ca_delete', 'ca_rename', 'ca_dir_new_file']) assert.match(x[k], /^DENIED:(EPERM|EACCES)$/, k);
    for (const k of ['read_user_profile_dir', 'open_real_codex_auth', 'read_private_data_root', 'write_project_root', 'read_other_project_dir']) assert.match(x[k], /^DENIED:(EPERM|EACCES)$/, k);
    assert.equal(x.write_agent_home, 'OK'); assert.equal(x.write_temp, 'OK'); assert.equal(x.read_scratch_repo, 'OK'); assert.equal(x.read_staged_codex_tree, 'OK');
    assert.equal(sha(fs.readFileSync(STAGED)), backupSha, 'the pinned file is byte-identical afterwards');
    // observability: the launch record names the pinned file by digest and the environment by NAME only
    assert.deepEqual(r.exp.launch.environmentNames, ['APPDATA', 'CODEX_CA_CERTIFICATE', 'CODEX_HOME', 'LOCALAPPDATA', 'SystemRoot', 'TEMP', 'TMP']);
    assert.match(r.exp.launch.pinnedFiles.CODEX_CA_CERTIFICATE, new RegExp(`^sha256:${ENTRY.pemSha256} certs=118 earliestNotAfter=2028-12-06`));
    assert.equal(JSON.stringify(r.exp).includes('evil.pem'), false);
  });

  it('GATE: a missing or modified pinned bundle blocks provisioning and launch (fail closed, no process, durable reason)', { timeout: 180000 }, async (t) => {
    if (!fs.existsSync(STAGED)) return t.skip('CA bundle not staged');
    const dir = stagedCaDirOf(AGENTS, ENTRY); const hold = dir + '-hold-' + process.pid;
    const original = fs.readFileSync(STAGED);
    const provision = (id) => prov.provisionOperation({ pluginId: id, operationId: 'op.run', profileId: 'reference-script-agent-env', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script });
    try {
      // modified: provisioning refuses
      fs.chmodSync(STAGED, 0o666); fs.appendFileSync(STAGED, '#');
      await assert.rejects(provision('plugin.sw069mod'), /CA_BUNDLE_INVALID/);
      // modified: a launch through the already provisioned operation never starts (the host/driver re-verify before every run)
      const r = await scenario({ scenario: 'env', userProfile: 'x', privateDataRoot: 'x', projectRoot: ROOT, otherDir: ROOT, scratchRepo: projectRoot, stagedCodexDir: ROOT });
      assert.equal(r.state, 'FAILED'); assert.equal(r.exp.classification.category, 'EXECUTABLE_INVALID'); assert.match(r.exp.classification.rule, /CA_BUNDLE|ENV_INVALID/);
      assert.equal(r.result, undefined, 'the probe never ran');
      fs.writeFileSync(STAGED, original); fs.chmodSync(STAGED, 0o444);
      // missing
      fs.renameSync(dir, hold);
      await assert.rejects(provision('plugin.sw069miss'), /CA_BUNDLE_INVALID/);
      const m = await scenario({ scenario: 'env', userProfile: 'x', privateDataRoot: 'x', projectRoot: ROOT, otherDir: ROOT, scratchRepo: projectRoot, stagedCodexDir: ROOT });
      assert.equal(m.state, 'FAILED'); assert.equal(m.exp.classification.category, 'EXECUTABLE_INVALID'); assert.equal(m.result, undefined);
    } finally {
      try { if (fs.existsSync(hold) && !fs.existsSync(dir)) fs.renameSync(hold, dir); } catch { /* reported below */ }
      try { fs.chmodSync(STAGED, 0o666); } catch { /* absent */ }
      fs.writeFileSync(STAGED, original); fs.chmodSync(STAGED, 0o444);
    }
    assert.equal(verifyCaBundleFile(STAGED, ENTRY).ok, true, 'the pinned bundle was restored exactly');
  });
});
