import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import https from 'node:https';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { rootCertificates } from 'node:tls';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';
import { createProvisionedExecution } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { ExecutionTelemetry } from '../../apps/daemon/dist/storage/executionTelemetry.js';
import { REVIEWED_CA_BUNDLES, stagedCaFileOf, verifyCaBundleFile } from '../../apps/daemon/dist/runtime/trustedCaBundle.js';
import { REVIEWED_AGENT_BUILDS, stagedEntrypointOf } from '../../apps/daemon/dist/runtime/trustedAgentStaging.js';
import { createScratchProject, stageBenignScript } from '../../apps/daemon/dist/bootstrap/setup.js';

/**
 * SW-069 NON-MODEL TLS acceptance for the restricted identity (opt-in; outside the `npm test` globs; contacts chatgpt.com only through Codex's own `doctor` reachability checks, which are
 * not inference requests; no model, no prompt, no login traffic):
 *   node --test tests/real-cli/sw069-codex-tls.test.mjs
 * Everything that matters runs AS THE PRODUCTION RESTRICTED_LOW_INTEGRITY PROCESS of the 'reference-script-agent-env' profile (isolated home + pinned CA bundle in its fixed
 * environment), which launches the staged, pinned Codex 0.167.0 `doctor`. Local HTTPS servers with deliberately bad certificates prove that configuring a CA bundle does not weaken
 * certificate verification.
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw069', 'tls-' + crypto.randomBytes(4).toString('hex'));
const AGENTS = path.join(ROOT, '.switchyard-data', 'agents');
const ENTRY = REVIEWED_CA_BUNDLES['mozilla-node-v24.20.0-win-x64'];
const PINNED = stagedCaFileOf(AGENTS, ENTRY);
const CODEX = stagedEntrypointOf(AGENTS, REVIEWED_AGENT_BUILDS['codex-0.167.0-win32-x64']);
const OPENSSL = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
const PROJECT = 'project.sw069tls'; const ORIGIN = 'chrome-extension://' + 'd'.repeat(32);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TERMINAL = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN']);

let ledger, dbFile, authority, coordinator, prov, tel, principalId, script, LAB, homeLocal; let servers = {};
const lastState = (id) => { const l = ledger.getRunEvidence(id).lifecycle; return l.length ? l[l.length - 1].state : 'NONE'; };

async function probe(sc) {
  const k = crypto.randomBytes(6).toString('hex');
  const { runId } = coordinator.prepareIntent(principalId, { schemaVersion: 1, requestId: 'req.' + k, idempotencyKey: 'idem.' + k, projectId: PROJECT, pluginId: 'plugin.sw067codex', operationId: 'op.tlsdiag', params: { prompt: JSON.stringify({ ...sc, codexExe: CODEX }) }, requestedAt: new Date().toISOString(), requiresUserApproval: true });
  const a = authority.issueLocalApprovalChallenge({ principalId, runId });
  assert.equal(coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK').lifecycleState, 'QUEUED');
  prov.launcher.launch(principalId, runId);
  const end = Date.now() + 80000; while (Date.now() < end && !TERMINAL.has(lastState(runId))) await sleep(200);
  const state = lastState(runId);
  const raw = new DatabaseSync(dbFile, { readOnly: true }); let msg; try { msg = raw.prepare('SELECT final_message FROM run_outcomes WHERE run_id = ?').get(runId)?.final_message; } finally { raw.close(); }
  assert.equal(state, 'COMPLETED', 'probe run: ' + state + ' ' + JSON.stringify(tel.exportEvidence({ runId }, state)?.classification));
  return JSON.parse(msg);
}

function lab() {
  const o = (...a) => execFileSync(OPENSSL, a, { cwd: LAB, windowsHide: true, stdio: 'pipe' });
  const ca = (n) => o('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${n}.key`, '-out', `${n}.pem`, '-days', '30', '-subj', `/CN=SW069 ${n}`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  const leaf = (n, issuer, san, dates) => {
    o('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${n}.key`, '-out', `${n}.csr`, '-subj', `/CN=${n}`);
    fs.writeFileSync(path.join(LAB, `${n}.ext`), `subjectAltName=${san}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n`);
    o('x509', '-req', '-in', `${n}.csr`, '-CA', `${issuer}.pem`, '-CAkey', `${issuer}.key`, '-CAcreateserial', '-out', `${n}.pem`, '-extfile', `${n}.ext`, ...(dates ? ['-not_before', dates[0], '-not_after', dates[1]] : ['-days', '10']));
  };
  ca('goodca'); ca('otherca'); ca('rootx');
  leaf('valid', 'goodca', 'IP:127.0.0.1,DNS:localhost'); leaf('expired', 'goodca', 'IP:127.0.0.1,DNS:localhost', ['20200101000000Z', '20200102000000Z']);
  leaf('wronghost', 'goodca', 'DNS:not-this-host.example'); leaf('untrusted', 'otherca', 'IP:127.0.0.1,DNS:localhost');
  o('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'inter.key', '-out', 'inter.csr', '-subj', '/CN=SW069 inter');
  fs.writeFileSync(path.join(LAB, 'inter.ext'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
  o('x509', '-req', '-in', 'inter.csr', '-CA', 'rootx.pem', '-CAkey', 'rootx.key', '-CAcreateserial', '-out', 'inter.pem', '-extfile', 'inter.ext', '-days', '10');
  leaf('chainbreak', 'inter', 'IP:127.0.0.1,DNS:localhost'); // the server sends the leaf only: the intermediate is missing
}

before(async (t) => {
  if (!fs.existsSync(PINNED) || !fs.existsSync(CODEX)) { t.skip('stage-ca and stage-codex first'); return; }
  assert.equal(verifyCaBundleFile(PINNED, ENTRY).ok, true);
  fs.mkdirSync(SCRATCH, { recursive: true });
  dbFile = path.join(SCRATCH, 'secure-ledger.db');
  const repo = createScratchProject(path.join(SCRATCH, 'repo'));
  const stage = stageBenignScript(ROOT, path.join(SCRATCH, 'scripts'));
  script = path.join(path.dirname(stage), 'sw069ProbeCli.mjs'); fs.copyFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw069ProbeCli.mjs'), script);
  ledger = new SqliteLedger(dbFile); let p;
  authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: (op) => p?.resolve(op) });
  authority.registerApprovedProject(PROJECT, repo);
  const ch = authority.issuePairingChallenge(ORIGIN); principalId = authority.completePairing(ch.challengeId, ch.code, ORIGIN).principalId;
  coordinator = new DurableIntentCoordinator(ledger, Date.now, authority); tel = new ExecutionTelemetry(ledger);
  prov = p = await createProvisionedExecution({ ledger, authority, coordinator, now: Date.now, projectRoot: ROOT, devSmokeProfiles: true, telemetry: tel });
  await prov.provisionOperation({ pluginId: 'plugin.sw067codex', operationId: 'op.tlsdiag', profileId: 'reference-script-agent-env', executablePath: fs.realpathSync.native(process.execPath), codeInputPath: script });
  authority.grantOperation(principalId, PROJECT, 'plugin.sw067codex', 'op.tlsdiag', 'read', new Date(Date.now() + 3600e3), true);
  homeLocal = path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home', 'plugin.sw067codex', 'local');
  LAB = path.join(homeLocal, 'lab'); fs.mkdirSync(LAB, { recursive: true });
  if (!fs.existsSync(OPENSSL)) return;
  lab();
  const mozilla = rootCertificates.join('\n') + '\n';
  for (const [name, extra] of [['mozilla+goodca', 'goodca'], ['mozilla+rootx', 'rootx']]) fs.writeFileSync(path.join(LAB, name + '.pem'), mozilla + fs.readFileSync(path.join(LAB, extra + '.pem'), 'utf8'));
  fs.copyFileSync(path.join(LAB, 'goodca.pem'), path.join(LAB, 'goodca-only.pem'));
  for (const name of ['valid', 'expired', 'wronghost', 'untrusted', 'chainbreak']) {
    const srv = https.createServer({ key: fs.readFileSync(path.join(LAB, `${name}.key`)), cert: fs.readFileSync(path.join(LAB, `${name}.pem`)) }, (q, s) => { s.writeHead(405); s.end(); });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r)); servers[name] = { srv, port: srv.address().port };
  }
});
after(() => { for (const s of Object.values(servers)) s.srv.close(); try { ledger?.close(); } catch { /* closed */ } try { fs.rmSync(path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home', 'plugin.sw067codex', 'local', 'lab'), { recursive: true, force: true }); fs.rmSync(SCRATCH, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { /* reported by the next run */ } });

describe('SW-069 restricted Codex: connectivity with the pinned bundle (HTTPS and WebSocket, real endpoints, certificate verification ON)', () => {
  it('WITHOUT the bundle the restricted identity reproduces the SW-067 failure; WITH the pinned bundle (the production environment) both HTTPS and WebSocket succeed', { timeout: 200000 }, async (t) => {
    if (!fs.existsSync(PINNED)) return t.skip('not staged');
    const without = await probe({ scenario: 'doctor', caFile: null });
    assert.equal(without.auth, 'ok');
    assert.equal(without.http, 'fail', 'the original failure reproduces without the bundle: ' + JSON.stringify(without));
    assert.notEqual(without.ws, 'ok');
    const withPinned = await probe({ scenario: 'doctor' }); // the production environment: CODEX_CA_CERTIFICATE = the pinned file
    fs.writeFileSync(path.join(ROOT, '.switchyard-dev', 'cache', 'sw069', 'restricted-doctor-pinned.json'), JSON.stringify({ without, withPinned }, null, 2));
    assert.equal(withPinned.http, 'ok', JSON.stringify(withPinned)); assert.equal(withPinned.ws, 'ok'); assert.match(withPinned.ws_detail, /101/); assert.equal(withPinned.auth, 'ok');
    assert.match(withPinned.public_cdn ?? '', /reachable \(HTTP 200\)/);
  });
});

describe('SW-069 a CA bundle does NOT disable TLS verification (as the restricted identity, local servers, the bundle configured)', () => {
  const cases = [
    ['control: a valid certificate whose CA IS in the bundle is accepted', 'valid', 'mozilla+goodca.pem', 'ok'],
    ['the same valid certificate whose CA is NOT in the bundle (pinned Mozilla roots only) is refused', 'valid', null, 'fail'],
    ['a certificate from an untrusted CA is refused', 'untrusted', 'mozilla+goodca.pem', 'fail'],
    ['an expired certificate (CA trusted) is refused', 'expired', 'mozilla+goodca.pem', 'fail'],
    ['a certificate for the wrong host name (CA trusted) is refused', 'wronghost', 'mozilla+goodca.pem', 'fail'],
    ['an incomplete chain (intermediate not sent, only the root trusted) is refused', 'chainbreak', 'mozilla+rootx.pem', 'fail'],
  ];
  for (const [label, server, bundle, expect] of cases) {
    it(label, { timeout: 200000 }, async (t) => {
      if (!fs.existsSync(OPENSSL)) return t.skip('openssl (Git for Windows) is needed to forge the test certificates');
      const caFile = bundle === null ? PINNED : path.join(LAB, bundle);
      const r = await probe({ scenario: 'doctor', port: servers[server].port, caFile });
      assert.equal(r.http, expect, label + ' ' + JSON.stringify(r));
      if (expect === 'fail') assert.match(r.local_detail ?? '', /TLS handshake or certificate validation failed/);
      else assert.match(r.local_detail ?? '', /reachable \(HTTP 405\)/);
    });
  }
});

describe('SW-069 what the bundle means (measured, not assumed)', () => {
  it('Codex ADDS the configured roots to the trust it already has: as the NORMAL user a bundle holding only a private CA still validates public hosts, so the bundle is neither exclusive trust nor an endpoint restriction', { timeout: 120000 }, async (t) => {
    if (!fs.existsSync(OPENSSL) || !servers.valid) return t.skip('lab unavailable');
    const H = path.join(ROOT, '.switchyard-data', 'child-tmp', 'agent-home', 'plugin.sw067codex');
    const env = { ...process.env, CODEX_HOME: path.join(H, 'codex'), LOCALAPPDATA: path.join(H, 'local'), APPDATA: path.join(H, 'roaming'), CODEX_CA_CERTIFICATE: path.join(LAB, 'goodca-only.pem') };
    const o = path.join(SCRATCH, 'normal-doctor.json'); const fo = fs.openSync(o, 'w');
    await new Promise((res) => { const c = spawn(CODEX, ['doctor', '--json', '-c', 'cli_auth_credentials_store=file', '-c', `chatgpt_base_url=https://127.0.0.1:${servers.valid.port}/backend-api/`], { env, windowsHide: true, stdio: ['ignore', fo, 'ignore'] }); const tm = setTimeout(() => c.kill(), 90000); c.on('exit', () => { clearTimeout(tm); res(); }); });
    fs.closeSync(fo);
    const j = JSON.parse(fs.readFileSync(o, 'utf8')); const d = Object.values(j.checks['network.provider_reachability'].details).map(String);
    assert.ok(d.some((v) => v.includes('127.0.0.1') && /reachable \(HTTP 405\)/.test(v)), 'the private CA in the bundle is trusted');
    assert.ok(d.some((v) => /oaistatic/.test(v) && /reachable \(HTTP 200\)/.test(v)), 'public roots still validate although the bundle held no public root: the bundle ADDS trust');
    assert.equal(j.checks['network.websocket_reachability'].status, 'ok');
  });
});
