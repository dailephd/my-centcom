import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { PassThrough } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

/**
 * SW-060 contract tests for operator-provisioned execution: (1) the ledger rows that hold the operator's non-secret configuration; (2) the attended console
 * commands that are the ONLY way to create them (validation, no side effects on refusal); (3) the reviewed profiles; (4) the static boundaries that keep
 * provisioning out of HTTP, the browser and the environment. The real end-to-end behaviour (a provisioned benign operation run through the production startup,
 * restart re-verification, tamper, disable) is in tests/vertical/b05-secure-return.probe.mjs with B05_COMPOSITION=production.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const dist = (...p) => pathToFileURL(path.join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const { SqliteLedger, LEDGER_SCHEMA_VERSION } = await import(dist('storage', 'sqliteLedger.js'));
const { createOperatorConsole } = await import(dist('bootstrap', 'operatorConsole.js'));
const { REVIEWED_PROFILES, PRODUCTION_PROFILES, DEV_SMOKE_PROFILES, profilesFor } = await import(dist('runtime', 'provisionedExecution.js'));
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const src = (...p) => fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'src', ...p), 'utf8');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

describe('SW-060 ledger: provisioned_operations (schema v6)', () => {
  function open() {
    const dir = fs.mkdtempSync(path.join(process.env.TEMP ?? os.tmpdir(), 'b06-ledger-'));
    const file = path.join(dir, 'l.db');
    return { ledger: new SqliteLedger(file), file, dir, close(l) { l?.close(); fs.rmSync(dir, { recursive: true, force: true }); } };
  }
  const row = (over = {}) => ({ pluginId: 'plugin.a', operationId: 'op.a', profileId: 'reference-script-stdin', executablePath: 'C:\\x\\node.exe', executableSha256: sha('e'), codeInputs: ['C:\\x\\s.mjs'], codeInputsSha256: sha('c'), manifestFingerprint: sha('m'), createdAt: '2026-11-06T00:00:00.000Z', ...over });

  it('stores only non-secret configuration, lists it back, refuses a duplicate, and disabling is one-way', () => {
    assert.equal(LEDGER_SCHEMA_VERSION, 15); // SW-106 preserves execution policy and adds infrastructure evidence subjects
    const o = open();
    try {
      o.ledger.insertProvisionedOperation(row(), '2026-11-06T00:00:01.000Z');
      assert.throws(() => o.ledger.insertProvisionedOperation(row(), '2026-11-06T00:00:02.000Z'), /UNIQUE|constraint/i);
      const [r] = o.ledger.listProvisionedOperations();
      assert.deepEqual([r.pluginId, r.operationId, r.profileId, r.enabled, r.disabledReason, r.codeInputs], ['plugin.a', 'op.a', 'reference-script-stdin', true, null, ['C:\\x\\s.mjs']]);
      assert.equal(o.ledger.disableProvisionedOperation('plugin.a', 'op.a', 'DISABLED_BY_OPERATOR', '2026-11-06T00:00:03.000Z'), true);
      assert.equal(o.ledger.disableProvisionedOperation('plugin.a', 'op.a', 'AGAIN', '2026-11-06T00:00:04.000Z'), false, 'a second disable changes nothing');
      const [d] = o.ledger.listProvisionedOperations();
      assert.deepEqual([d.enabled, d.disabledReason], [false, 'DISABLED_BY_OPERATOR']);
      const raw = new DatabaseSync(o.file);
      assert.deepEqual(raw.prepare("SELECT name FROM pragma_table_info('provisioned_operations') ORDER BY cid").all().map((c) => c.name),
        ['plugin_id', 'operation_id', 'profile_id', 'executable_path', 'executable_sha256', 'code_inputs_json', 'code_inputs_sha256', 'manifest_fingerprint', 'enabled', 'disabled_reason', 'created_at', 'updated_at'], 'no prompt, token, credential or environment column exists');
      raw.close();
    } finally { o.close(o.ledger); }
  });

  it('the schema refuses rows with a short digest, an empty id or a non-boolean enabled flag', () => {
    const o = open();
    try {
      assert.throws(() => o.ledger.insertProvisionedOperation(row({ executableSha256: 'abc' }), 'n'), /CHECK/i);
      assert.throws(() => o.ledger.insertProvisionedOperation(row({ manifestFingerprint: 'abc' }), 'n'), /CHECK/i);
      const raw = new DatabaseSync(o.file);
      assert.throws(() => raw.prepare("INSERT INTO provisioned_operations VALUES ('p','o','x','C:\\a',?,'[]',NULL,?,2,NULL,'a','a')").run(sha('e'), sha('m')), /CHECK/i);
      assert.throws(() => raw.prepare("INSERT INTO provisioned_operations VALUES ('','o','x','C:\\a',?,'[]',NULL,?,1,NULL,'a','a')").run(sha('e'), sha('m')), /CHECK/i);
      raw.close();
    } finally { o.close(o.ledger); }
  });
});

describe('SW-060 attended console: provision / provisioned / disable', () => {
  function consoleWith(actions) {
    const input = new PassThrough(); const output = new PassThrough(); const lines = []; let buf = '';
    output.on('data', (d) => { buf += d.toString(); let i; while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); } });
    const c = createOperatorConsole({ input, output, actions, allowInjectedTestStreams: true });
    void c.run();
    const say = async (line) => { const n = lines.length; input.write(line + '\n'); for (let i = 0; i < 100 && lines.length === n; i += 1) await new Promise((r) => setTimeout(r, 10)); await new Promise((r) => setTimeout(r, 20)); return lines.slice(n); };
    return { say, lines, close: () => c.close() };
  }
  const baseActions = (calls, over = {}) => ({
    issuePairingCodeForExtension: () => ({ challengeId: 'c', code: 'x', expiresAt: 'e' }), grantVerifiedOperation: () => ({ expiresAt: 'e' }),
    revokeOperationGrant: () => ({ revoked: 0 }), issuePendingRunApproval: () => ({ approvalId: 'a'.repeat(16), approvalCode: 'c', expiresAt: 'e' }), ...over,
  });
  const GOOD = 'provision plugin.a op.a reference-script-stdin C:\\Program%20Files\\nodejs\\node.exe C:\\work\\s.mjs';

  it('without the SW-060 actions the commands answer ERR NOT_AVAILABLE and nothing happens', async () => {
    const c = consoleWith(baseActions([]));
    assert.deepEqual((await c.say(GOOD)).slice(-1), ['ERR NOT_AVAILABLE']);
    assert.deepEqual(await c.say('provisioned'), ['ERR NOT_AVAILABLE']); assert.deepEqual(await c.say('disable plugin.a op.a'), ['ERR NOT_AVAILABLE']);
    c.close();
  });

  it('a valid command reaches the action with decoded %20 paths and no other field; every malformed command is refused BEFORE the action', async () => {
    const calls = [];
    const c = consoleWith(baseActions(calls, {
      provisionOperation: async (a) => { calls.push(a); return { executableSha256: sha('e'), manifestFingerprint: sha('m') }; },
      listProvisioned: () => [{ pluginId: 'plugin.a', operationId: 'op.a', profileId: 'reference-script-stdin', enabled: true, executableSha256: sha('e'), disabledReason: null }],
      disableProvisioned: (p, o) => { calls.push(['disable', p, o]); return true; },
    }));
    const ok = await c.say(GOOD);
    assert.match(ok.at(-1), /^PROVISION OK exe-sha256=[0-9a-f]{64} manifest=[0-9a-f]{16} /);
    assert.deepEqual(calls, [{ pluginId: 'plugin.a', operationId: 'op.a', profileId: 'reference-script-stdin', executablePath: 'C:\\Program Files\\nodejs\\node.exe', codeInputPath: 'C:\\work\\s.mjs' }]);
    calls.length = 0;
    for (const bad of [
      'provision plugin.a op.a', 'provision plugin.a op.a reference-script-stdin', 'provision a b c d e f',
      'provision plugin.a op.a Reference-Script C:\\x\\node.exe', 'provision plugin.a op.a ref/script C:\\x\\node.exe',
      'provision plugin.a op.a reference-script-stdin node.exe', 'provision plugin.a op.a reference-script-stdin \\\\host\\share\\node.exe', 'provision plugin.a op.a reference-script-stdin /c/x/node.exe',
      'provision plugin.a op.a reference-script-stdin C:\\x\\..\\y\\node.exe', 'provision plugin.a op.a reference-script-stdin C:\\x\\node.exe%2e%2e', 'provision plugin.a op.a reference-script-stdin C:\\x\\node.exe C:\\y\\..\\s.mjs',
      'provision plugin.a op.a reference-script-stdin C:\\x\\node.exe C:\\y\\s.mjs extra', 'provision plugin.a op.a reference-script-stdin "C:\\x\\node.exe"', 'provision plugin.a op.a reference-script-stdin C:\\x\\no;de.exe|calc',
    ]) {
      const out = await c.say(bad);
      assert.match(out.at(-1), /^ERR (BAD_ARGUMENT|BAD_ARITY|INVALID_INPUT)$/, bad);
    }
    assert.deepEqual(calls, [], 'no malformed command reached the action');
    assert.equal((await c.say('provisioned')).at(-1), 'PROVISIONED COUNT=1');
    assert.match((await c.say('provisioned'))[0], /^PROVISIONED plugin\.a op\.a profile=reference-script-stdin enabled=1 exe-sha256=[0-9a-f]{16}$/);
    assert.equal((await c.say('disable plugin.a op.a')).at(-1), 'DISABLE OK (one-way: provision again under a new plugin id after restart)');
    assert.deepEqual(calls, [['disable', 'plugin.a', 'op.a']]);
    c.close();
  });

  it('an action failure is reported as a fixed code only; its message never reaches the terminal', async () => {
    const c = consoleWith(baseActions([], { provisionOperation: async () => { throw new Error('REGISTRATION_REFUSED: C:\\secret\\path leaked'); } }));
    const out = await c.say(GOOD);
    assert.equal(out.at(-1), 'PROVISION ERR REGISTRATION_REFUSED'); assert.equal(out.join('').includes('secret'), false);
    c.close();
  });
});

describe('SW-060 reviewed profiles', () => {
  it('every profile is a fixed, prompt-less, stdin, read-only template; no shell, no bypass flag, no placeholder, no environment', () => {
    const names = Object.keys(REVIEWED_PROFILES).sort();
    assert.deepEqual(names, ['codex-exec-mock-provider-mcp-stdin', 'codex-exec-readonly-stdin', 'reference-script-agent-env', 'reference-script-stall', 'reference-script-stdin'], 'adding a profile is a code change that must update this list');
    // SW-061: a normal start offers ONLY the production profile; the benign reference profiles exist only when trusted startup asks for them
    assert.deepEqual(Object.keys(PRODUCTION_PROFILES), ['codex-exec-readonly-stdin']);
    assert.deepEqual(Object.keys(DEV_SMOKE_PROFILES).sort(), ['codex-exec-mock-provider-mcp-stdin', 'reference-script-agent-env', 'reference-script-stall', 'reference-script-stdin']); // SW-074: the scripted non-model endpoint twin of the Codex profile (loopback only); // SW-069: agent-env = the benign twin of the Codex environment
    assert.deepEqual(Object.keys(profilesFor(false)), ['codex-exec-readonly-stdin']); assert.deepEqual(Object.keys(profilesFor(true)).sort(), names);
    assert.equal(Object.isFrozen(PRODUCTION_PROFILES) && Object.isFrozen(DEV_SMOKE_PROFILES), true);
    for (const p of Object.values(REVIEWED_PROFILES)) {
      const args = p.buildArgs(p.codeInputs === 1 ? ['C:\\s.mjs'] : [], { devMockResponsesPort: 45678 });
      assert.ok(Array.isArray(args) && args.every((a) => typeof a === 'string' && a.length > 0), p.id);
      assert.equal(args.some((a) => /\{\{|\}\}|%[A-Za-z]|\$\{|dangerous|yolo|full-auto|bypass|skip-permissions|add-dir|allow-all|danger-full-access/i.test(a)), false, p.id + ' carries no placeholder or permission-bypass flag');
      assert.ok(/\.exe$/i.test(p.executableName) && p.timeoutMs > 0 && p.timeoutMs <= 120_000, p.id);
      assert.ok(p.codeInputs === 0 || p.codeInputs === 1);
    }
    assert.deepEqual(REVIEWED_PROFILES['codex-exec-readonly-stdin'].buildArgs([]), ['exec', '--json', '--ephemeral', '--sandbox', 'read-only', '--skip-git-repo-check', '-c', 'cli_auth_credentials_store=file']);
    assert.equal(Object.isFrozen(REVIEWED_PROFILES), true);
  });
});

describe('SW-060 static boundaries', () => {
  const pe = strip(src('runtime', 'provisionedExecution.ts'));
  const sm = strip(src('bootstrap', 'secureMain.ts'));
  const main = strip(src('bootstrap', 'main.ts'));
  const routes = strip(src('transports', 'http', 'secureRoutes.ts'));
  const ext = strip(['background/secureWorker.ts', 'sidepanel/main.ts', 'content/secureInsert.ts'].map((f) => fs.readFileSync(path.join(ROOT, 'apps', 'extension', 'src', ...f.split('/')), 'utf8')).join('\n'));

  it('the composition is reachable only from trusted startup: no HTTP route, no environment variable, no browser code names it', () => {
    assert.equal(/provision/i.test(routes), false, 'no HTTP route provisions anything');
    assert.equal(/provision/i.test(ext), false, 'the extension has no provisioning message');
    assert.equal(/provision|launcher/i.test(main), false, 'the ordinary entry point is unchanged and supplies no launcher');
    assert.equal(/process\.env/.test(pe.replace(/process\.env\.(SystemRoot|SystemDrive|ProgramFiles|ProgramW6432)/g, '')), false, 'only fixed Windows location variables are read; nothing selects an executable');
    assert.equal(/process\.env/.test(sm), false);
    // SW-061: the dev-smoke switch is read by the ordinary entry point as a plain trusted-startup flag (never by secureMain, never over HTTP) and is announced on start
    assert.match(main, /devSmokeProfiles: process\.env\.MY_CENTCOM_DEV_SMOKE === '1'/);
    assert.match(main, /DEV_SMOKE profiles are ENABLED/);
    assert.match(sm, /devSmokeProfiles: options\.devSmokeProfiles === true/);
  });

  it('secureMain constructs the composition only when no test seam is injected, and an injected seam still wins', () => {
    assert.match(sm, /if \(!options\.createRunLauncher\) provisionedRef = await createProvisionedExecution\(/);
    assert.match(sm, /options\.createRunLauncher \? options\.createRunLauncher\(\{ ledger, authority, coordinator, now \}\) : provisionedRef\?\.launcher/);
    assert.match(sm, /catalog\.resolve\(op\) \?\? provisionedRef\?\.resolve\(op\)/, 'a static catalog entry is consulted first');
  });

  it('the composition never builds a shell string, never searches PATH, never auto-re-enables a row, and keeps provider detail inside reviewed profiles', () => {
    assert.equal(/shell\s*:\s*true|cmd\.exe|powershell|ShellExecute|where\.exe/i.test(pe), false);
    assert.equal(/allowShell:\s*true/.test(pe), false); assert.match(pe, /allowShell: false/);
    assert.equal(/SET enabled = 1|enabled\s*=\s*1\s+WHERE/i.test(src('storage', 'sqliteLedger.ts').replace(/INSERT INTO provisioned_operations[^;]*;/g, '')), false, 'no SQL path re-enables a row');
    assert.match(pe, /RECHECK_FAILED_AT_STARTUP/);
    assert.match(pe, /pinned\.sha !== r\.executableSha256 \|\| pinned\.fingerprint !== r\.manifestFingerprint \|\| pinned\.codeSha !== r\.codeInputsSha256/);
    assert.equal(/codex|claude/i.test(strip(src('transports', 'http', 'secureRoutes.ts')) + strip(src('runs', 'runExecutor.ts')) + strip(src('storage', 'sqliteLedger.ts'))), false, 'no provider name outside the C06 profile table');
  });
});
