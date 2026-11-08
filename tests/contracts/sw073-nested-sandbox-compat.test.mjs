import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { codexInnerSandboxCanStart, predictCodexUnmatchedCommand } from '../../apps/daemon/dist/runtime/executionDiagnostics.js';
import { PRODUCTION_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';
import { modelRunGate } from '../fixtures/sw071AcceptanceRecorder.mjs';

/**
 * SW-073: why Codex 0.167.0's unelevated Windows sandbox cannot start inside the my-centcom restricted identity, pinned deterministically and OFFLINE.
 * Part A is a pure model of the proven rule. Part B runs REAL Windows token operations (CreateRestrictedToken handles only: nothing is launched, no ACL or setting changes) from
 * the in-box C# probe (tests/fixtures/sw073NestedSandboxProbe.cs) on controlled outer-token shapes, so a change in Windows or in our identity shape fails loudly. Part C ties the model's
 * assumption (the supervisor identity carries restricting SIDs) to the supervisor source.
 */
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..'));
const ARGV = PRODUCTION_PROFILES['codex-exec-readonly-stdin'].buildArgs([]);
const UNELEVATED = [...ARGV, '-c', 'windows.sandbox="unelevated"'];

describe('SW-073 A: the startability model', () => {
  it('unelevated + restricted outer token => cannot start (WRITE_RESTRICTED from a restricted base = ERROR_INVALID_PARAMETER 87); unrestricted base => can; disabled => nothing to start', () => {
    assert.deepEqual(codexInnerSandboxCanStart({ sandboxLevel: 'unelevated', outerTokenRestricted: true }).canStart, false);
    assert.match(codexInnerSandboxCanStart({ sandboxLevel: 'unelevated', outerTokenRestricted: true }).reason, /\(87\)/);
    assert.match(codexInnerSandboxCanStart({ sandboxLevel: 'unelevated', outerTokenRestricted: true }).reason, /\.sbx-denybin \(ERROR_ACCESS_DENIED 5;.*\(87\)/, 'the profile-write blocker comes first');
    assert.equal(codexInnerSandboxCanStart({ sandboxLevel: 'unelevated', outerTokenRestricted: false, outerCanWriteUserProfile: true }).canStart, true);
    assert.equal(codexInnerSandboxCanStart({ sandboxLevel: 'unelevated', outerTokenRestricted: false, outerCanWriteUserProfile: false }).canStart, false, 'an unrestricted token that cannot write the profile is still blocked by the denybin step');
    assert.equal(codexInnerSandboxCanStart({ sandboxLevel: 'disabled', outerTokenRestricted: true }).canStart, true);
    assert.equal(codexInnerSandboxCanStart({ sandboxLevel: 'elevated', outerTokenRestricted: true }).canStart, false, 'elevated needs administrator-run setup: not authorized, not assumed startable');
  });

  it('the model-run gate refuses the argv that SW-072 proposed (windows.sandbox="unelevated") under the restricted identity, even with VERIFIED readiness and an allow prediction', () => {
    assert.equal(predictCodexUnmatchedCommand(UNELEVATED), 'allow'); // the unmatched-command policy would be satisfied ...
    const g = modelRunGate({ readiness: { toolPolicy: 'VERIFIED' }, argv: UNELEVATED, predict: predictCodexUnmatchedCommand, canStartInnerSandbox: codexInnerSandboxCanStart, outerTokenRestricted: true });
    assert.equal(g.allowed, false); // ... but the sandbox it relies on cannot start
    assert.ok(g.reasons.some((r) => /inner sandbox cannot start/.test(r)));
    const ok = modelRunGate({ readiness: { toolPolicy: 'VERIFIED' }, argv: UNELEVATED, predict: predictCodexUnmatchedCommand, canStartInnerSandbox: codexInnerSandboxCanStart, outerTokenRestricted: false });
    assert.equal(ok.allowed, true, 'only a non-restricted outer token (which would give up the credential-read denial) satisfies this gate');
  });
});

describe('SW-073 B: the real Windows rule (token handles only, no launches)', () => {
  const dir = path.join(ROOT, '.switchyard-dev', 'cache', 'sw073', 'unit-' + crypto.randomBytes(4).toString('hex'));
  after(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  const csc = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  it('CreateRestrictedToken(1|4|8, {capability, logon, Everyone}) works from an unrestricted or privilege-stripped base and FAILS with 87 from any restricted base (the my-centcom shape included)', (t) => {
    if (process.platform !== 'win32' || !fs.existsSync(csc)) return t.skip('Windows in-box C# compiler not present');
    fs.mkdirSync(dir, { recursive: true });
    const exe = path.join(dir, 'probe.exe');
    execFileSync(csc, ['/nologo', '/target:exe', '/platform:x64', '/optimize+', '/out:' + exe, path.join(ROOT, 'tests', 'fixtures', 'sw073NestedSandboxProbe.cs')], { windowsHide: true, stdio: 'ignore' });
    const out = execFileSync(exe, ['variants'], { windowsHide: true, encoding: 'utf8', timeout: 60000 });
    const row = (k) => out.split(/\r?\n/).find((l) => l.startsWith('S7 ' + k)) ?? '';
    assert.match(row('V0'), /IsTokenRestricted=False\] -> inner OK/);
    assert.match(row('V1'), /IsTokenRestricted=True\] -> inner FAIL win32=87/, 'the my-centcom identity shape (DISABLE_MAX_PRIVILEGE + restricting SIDs)');
    assert.match(row('V2'), /IsTokenRestricted=False\] -> inner OK/, 'works only when NO restricting SIDs exist, which would drop the credential-read denial');
    assert.match(row('V3'), /IsTokenRestricted=True\] -> inner FAIL win32=87/);
  });
});

describe('SW-073 C: the assumption behind the model is tied to the supervisor source', () => {
  it('the RESTRICTED_LOW_INTEGRITY identity is built with CreateRestrictedToken and a non-empty restricting-SID set', () => {
    const src = fs.readFileSync(path.join(ROOT, 'apps', 'daemon', 'src', 'runtime', 'windows', 'supervisorMain.cs'), 'utf8');
    const m = /RestrictingSids\s*=\s*\{([^}]*)\}/.exec(src);
    assert.ok(m, 'RestrictingSids set present');
    assert.ok(m[1].split(',').filter((x) => /S-1-/.test(x)).length >= 1);
    assert.match(src, /CreateRestrictedToken\(source, 0x1, 0, IntPtr\.Zero, 0, IntPtr\.Zero, \(uint\)RestrictingSids\.Length/);
  });
});
