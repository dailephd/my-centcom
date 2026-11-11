import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, readdirSync, statSync, symlinkSync, rmdirSync, realpathSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { assertOrInitializePrivateDataRoot, verifyPrivateDataFiles, PrivateDataRootError } from '../../apps/daemon/dist/bootstrap/privateDataRoot.js';
import { startSecureDaemon, SecureStartupError } from '../../apps/daemon/dist/bootstrap/secureMain.js';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';

/**
 * SW-038 private data root (Windows). Uses ONLY directories this suite creates under the task-owned
 * .switchyard-data/sw038/ tree. The parent, the shared .switchyard-data tree and its existing database are
 * only ever read (icacls listing, stat) and are asserted unchanged. Reading ACLs back with icacls is an
 * independent check of what the helper reports; it is still a DACL check, NOT effective-token isolation.
 */

const ROOT = realpathSync.native(resolve('.'));
const TESTDATA = join(ROOT, '.switchyard-data', 'sw038');
const SHARED_DB = join(ROOT, '.switchyard-data', 'secure-ledger.db');
const USER = os.userInfo().username;

let base;
const icacls = (p) => execFileSync('icacls', [p], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 20000 });
const dirAcl = (p) => icacls(p).split('\n').slice(0).join('\n').replace(/Successfully processed[\s\S]*$/, '').trim();
const code = (fn) => { try { fn(); } catch (e) { return e instanceof PrivateDataRootError ? e.code : 'OTHER:' + e.message; } return 'NO_ERROR'; };

before(() => {
  assert.ok(existsSync(join(TESTDATA, '.sw038-owner')), 'test data root must be the task-owned SW-038 directory');
  base = join(TESTDATA, 'pdr-' + randomBytes(5).toString('hex'));
  mkdirSync(base);
  writeFileSync(join(base, '.sw038-owner'), 'owned by b02-private-data-root.test.mjs\n', { flag: 'wx' });
});
after(() => {
  const link = join(base ?? '', 'jx');
  try { rmdirSync(link); } catch { /* absent */ }
  if (base && existsSync(join(base, '.sw038-owner'))) rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

describe('SW-038 assertOrInitializePrivateDataRoot', () => {
  it('hardens a NEW directory to exactly {current user, SYSTEM}, no inheritance, and leaves the parent untouched', () => {
    const parentBefore = dirAcl(base);
    const sharedBefore = dirAcl(join(ROOT, '.switchyard-data'));
    const target = join(base, 'private-a');
    const r = assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target });
    assert.equal(r.verified, true);
    assert.equal(r.verification.created, true);
    assert.equal(r.verification.method, 'DACL_EXACT_SET_USER_AND_SYSTEM');
    assert.equal(r.verification.effectiveTokenIsolation, 'NOT_VERIFIED');
    assert.equal(r.canonicalDataRoot.toLowerCase(), target.toLowerCase());

    const acl = dirAcl(target);
    assert.match(acl, /NT AUTHORITY\\SYSTEM:\(OI\)\(CI\)\(F\)/);
    assert.match(acl, new RegExp(`\\\\${USER}:\\(OI\\)\\(CI\\)\\(F\\)`, 'i'));
    for (const forbidden of ['CodexSandboxUsers', 'Administrators', 'Everyone', 'Authenticated Users', 'BUILTIN\\Users', '(I)']) {
      assert.equal(acl.includes(forbidden), false, forbidden);
    }
    assert.equal(acl.split('\n').filter((l) => /:\(/.test(l)).length, 2, 'exactly two ACEs');
    assert.equal(dirAcl(base), parentBefore, 'the parent ACL is unchanged');
    assert.equal(dirAcl(join(ROOT, '.switchyard-data')), sharedBefore, 'the shared .switchyard-data ACL is unchanged');
  });

  it('is idempotent: a second call verifies the existing directory without modifying it', () => {
    const target = join(base, 'private-b');
    assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target });
    const before = dirAcl(target);
    const again = assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target });
    assert.equal(again.verification.created, false);
    assert.equal(dirAcl(target), before);
  });

  it('rejects a pre-existing insecure directory, fails closed, and does not rewrite it or add files', () => {
    const target = join(base, 'insecure');
    mkdirSync(target);
    writeFileSync(join(target, 'keep.txt'), 'user data');
    // Deliberately insecure disposable fixture; never depend on an ambient
    // developer-machine group or modify the shared parent ACL.
    execFileSync('icacls', [target, '/grant', '*S-1-5-32-545:(OI)(CI)(R)'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 20000 });
    const before = dirAcl(target);
    assert.match(before, /BUILTIN\\Users/, 'precondition: explicit broad read grant on this disposable target');
    assert.equal(code(() => assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target })), 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    assert.equal(dirAcl(target), before, 'ACL not rewritten');
    assert.deepEqual(readdirSync(target), ['keep.txt']);
  });

  it('loads the fixed Windows PowerShell modules despite an incompatible inherited module path', () => {
    const saved = process.env.PSModulePath;
    process.env.PSModulePath = join(base, 'missing-parent-modules');
    try {
      const target = join(base, 'native-modules');
      assert.equal(assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target }).verified, true);
      writeFileSync(join(target, 'data'), 'private');
      verifyPrivateDataFiles(target);
    } finally {
      if (saved === undefined) delete process.env.PSModulePath; else process.env.PSModulePath = saved;
    }
  });

  it('resolves the native LA trustee to its actual SID without allowing another administrator', () => {
    const target = join(base, 'administrator-alias');
    mkdirSync(target);
    const source = readFileSync(join(ROOT, 'apps/daemon/src/bootstrap/privateDataRoot.ts'), 'utf8');
    const start = source.indexOf('const PS_SCRIPT = `') + 'const PS_SCRIPT = `'.length;
    const script = Function('return `' + source.slice(start, source.indexOf('`;', start)) + '`;')();
    const ps = join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe');
    const env = { ...process.env, PSModulePath: join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/Modules'), MC_PATH: target, MC_PATHS: target, MC_OP: 'read' };
    // The OS resolves LA in this machine's security descriptor. No account,
    // token, global ACL or user-profile substitution is performed.
    execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', "$s='D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;LA)'; $d=New-Object System.Security.AccessControl.RawSecurityDescriptor($s); $u=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; if($d.DiscretionaryAcl[1].SecurityIdentifier.Value -ne $u){$s+='(A;OICI;FA;;;'+$u+')'}; $a=Get-Acl -LiteralPath $env:MC_PATH; $a.SetSecurityDescriptorSddlForm($s); Set-Acl -LiteralPath $env:MC_PATH -AclObject $a"], { env, windowsHide: true, shell: false, encoding: 'utf8', timeout: 30000 });
    const snapshot = JSON.parse(execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], { env, windowsHide: true, shell: false, encoding: 'utf8', timeout: 30000 }));
    const item = Array.isArray(snapshot.items) ? snapshot.items[0] : snapshot.items;
    assert.doesNotMatch(item.sddl, /;;;LA\)/);
    const admin = /;;;(S-1-5-21(?:-\d+)+-500)\)/.exec(item.sddl)?.[1];
    assert.ok(admin, item.sddl);
    if (snapshot.user === admin) {
      assert.equal(assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target }).verified, true);
    } else {
      assert.equal(code(() => assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target })), 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    }
  });

  it('rejects paths outside the allowed subtree, links, junctions, missing parents and non-directories', () => {
    const bad = (dataRoot, projectRoot = ROOT) => code(() => assertOrInitializePrivateDataRoot({ projectRoot, dataRoot }));
    assert.equal(bad('relative\\path'), 'DATA_ROOT_INVALID');
    assert.equal(bad(base + '\\a\\..\\b'), 'DATA_ROOT_INVALID'); // join() would normalize the '..' away, so concatenate
    assert.equal(bad(join(ROOT, '.switchyard-data')), 'DATA_ROOT_INVALID', 'the shared runtime-data tree itself is never a private root');
    assert.equal(bad(join(ROOT, '.switchyard-dev', 'cache', 'sw038', 'nope')), 'DATA_ROOT_INVALID');
    assert.equal(bad(join(ROOT, 'apps', 'x')), 'DATA_ROOT_INVALID');
    assert.equal(bad(join(ROOT, '..', 'outside-sw038')), 'DATA_ROOT_INVALID');
    assert.equal(bad(join(base, 'no-parent', 'child')), 'DATA_ROOT_INVALID', 'intermediate directories are never created');
    assert.equal(bad(join(base, 'x'), 'relative'), 'DATA_ROOT_INVALID');
    assert.equal(bad(join(base, 'x'), join(ROOT, 'does-not-exist')), 'DATA_ROOT_INVALID');
    writeFileSync(join(base, 'afile'), 'x');
    assert.equal(bad(join(base, 'afile')), 'DATA_ROOT_INVALID');
    const link = join(base, 'jx');
    symlinkSync(join(ROOT, 'apps'), link, 'junction');
    assert.equal(bad(link), 'DATA_ROOT_INVALID');
    assert.equal(bad(join(link, 'child')), 'DATA_ROOT_INVALID');
    assert.equal(existsSync(join(ROOT, 'apps', 'child')), false, 'nothing was created through the junction');
    rmdirSync(link);
  });

  it('verifies database, WAL and SHM as SQLite creates them, and fails if any file gains a broad grant', () => {
    const target = join(base, 'private-files');
    assertOrInitializePrivateDataRoot({ projectRoot: ROOT, dataRoot: target });
    const ledger = new SqliteLedger(join(target, 'secure-ledger.db'));
    try {
      assert.ok(existsSync(join(target, 'secure-ledger.db')));
      assert.ok(readdirSync(target).some((n) => n.endsWith('-wal') || n.endsWith('-shm')), 'WAL/SHM exist while the ledger is open');
      verifyPrivateDataFiles(target);
      for (const n of readdirSync(target)) {
        const t = icacls(join(target, n));
        assert.equal(/CodexSandboxUsers|Everyone|Administrators|BUILTIN\\Users/.test(t), false, n);
      }
      // a broad grant on the database file is detected, not trusted
      execFileSync('icacls', [join(target, 'secure-ledger.db'), '/grant', '*S-1-5-32-545:R'], { windowsHide: true, shell: false, encoding: 'utf8', timeout: 20000 });
      assert.equal(code(() => verifyPrivateDataFiles(target)), 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    } finally {
      ledger.close();
    }
  });
});

describe('SW-038 startSecureDaemon production data-root policy', () => {
  const opts = (dataRoot) => ({ projectRoot: ROOT, dataRoot });
  const rejects = async (o, c) => assert.rejects(async () => { const d = await startSecureDaemon(o); await d.close(); }, (e) => e instanceof SecureStartupError && e.code === c && e.message === c, c);

  it('refuses the shared .switchyard-data directory and never touches the existing database there', async () => {
    const before = existsSync(SHARED_DB) ? statSync(SHARED_DB) : undefined;
    await rejects(opts(join(ROOT, '.switchyard-data')), 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    if (before) {
      const after = statSync(SHARED_DB);
      assert.equal(after.size, before.size);
      assert.equal(after.mtimeMs, before.mtimeMs);
    }
  });

  it('refuses an insecure existing child before opening SQLite: no database is created in it', async () => {
    const target = join(base, 'insecure-start');
    mkdirSync(target);
    await rejects(opts(target), 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    assert.deepEqual(readdirSync(target), []);
  });

  it('starts on a fresh private child, creates the database inside the hardened directory, and restarts on it', async () => {
    const target = join(base, 'start-ok');
    const d = await startSecureDaemon(opts(target));
    try {
      assert.ok(existsSync(join(target, 'secure-ledger.db')));
      const acl = dirAcl(target);
      assert.equal(/CodexSandboxUsers|Administrators|Everyone|\(I\)/.test(acl), false);
    } finally { await d.close(); }
    const d2 = await startSecureDaemon(opts(target));
    await d2.close();
  });

  it('rejects every non-.switchyard-data child, including other cache paths, traversal and outside paths (the SW-034 scratch exception was removed by SW-040)', async () => {
    await rejects(opts(join(ROOT, '.switchyard-dev', 'cache', 'other-place')), 'DATA_ROOT_INVALID');
    await rejects(opts(base + '\\a\\..\\b'), 'DATA_ROOT_INVALID');
    await rejects(opts(join(ROOT, '..', 'outside-sw038')), 'DATA_ROOT_INVALID');
    await rejects({ projectRoot: ROOT, dataRoot: join(base, 'no-parent', 'child') }, 'DATA_ROOT_INVALID');
  });

  it('only the private-data-root helper may launch a process, and only a fixed PowerShell with shell disabled', () => {
    const src = readFileSync(join(ROOT, 'apps', 'daemon', 'src', 'bootstrap', 'privateDataRoot.ts'), 'utf8');
    assert.match(src, /shell: false/);
    assert.match(src, /windowsHide: true/);
    assert.equal((src.match(/execFileSync\(/g) ?? []).length, 1);
    for (const f of ['transports/http/secureRoutes.ts', 'runs/durableIntentCoordinator.ts', 'projects/pairedAuthority.ts', 'storage/sqliteLedger.ts', 'bootstrap/secureMain.ts', 'bootstrap/operatorConsole.ts']) {
      assert.doesNotMatch(readFileSync(join(ROOT, 'apps', 'daemon', 'src', ...f.split('/')), 'utf8'), /child_process|\bspawn\(|execFile|(?<![.\w])exec\(/, f);
    }
  });
});
