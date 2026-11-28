import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync } from 'node:fs';
import { isAbsolute, join, normalize, sep } from 'node:path';

/**
 * Windows private data root for the production SQLite ledger (B02-E).
 *
 * Contract: the data root must be a canonical, non-reparse-point subdirectory of <projectRoot>\.switchyard-data.
 * A directory THIS call creates is hardened (protected DACL, only the current user's SID and LOCAL SYSTEM,
 * full control, inherited by new children). An already existing directory is only VERIFIED, never rewritten.
 * If the exact DACL cannot be established or read back, startup fails closed with
 * PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED.
 *
 * What this proves: the DACL contains exactly {current user SID, S-1-5-18} and is not inherited from a parent.
 * What it does NOT prove: isolation from a process running under the same user SID, from an elevated or
 * backup-privileged administrator, or effective access for the CodexSandboxUsers token (no such token was
 * exercised). Those remain NOT_VERIFIED. Windows-native tooling is invoked with shell:false and windowsHide:true;
 * paths reach PowerShell through environment variables, never through command text.
 */

export type PrivateDataRootErrorCode = 'DATA_ROOT_INVALID' | 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED';

/** Sanitized: only a fixed code, never a path, SID or ACL text. */
export class PrivateDataRootError extends Error {
  constructor(public readonly code: PrivateDataRootErrorCode) {
    super(code);
    this.name = 'PrivateDataRootError';
  }
}

export interface PrivateDataRootResult {
  verified: true;
  canonicalDataRoot: string;
  verification: {
    created: boolean;
    method: 'DACL_EXACT_SET_USER_AND_SYSTEM';
    /** Always NOT_VERIFIED: no restricted or sandbox-group token was exercised. */
    effectiveTokenIsolation: 'NOT_VERIFIED';
  };
}

const SYSTEM_SID = 'S-1-5-18';
const same = (a: string, b: string): boolean => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => p.replace(new RegExp(`\\${sep}+$`), '');

function fail(code: PrivateDataRootErrorCode): never {
  throw new PrivateDataRootError(code);
}

/** Existing, real (non-link, non-junction, no short-name alias) directory; returns its canonical path. */
function realDir(p: string): string {
  try {
    const st = lstatSync(p);
    if (st.isSymbolicLink() || !st.isDirectory()) fail('DATA_ROOT_INVALID');
    const real = trimSep(realpathSync.native(p));
    if (!same(real, trimSep(normalize(p)))) fail('DATA_ROOT_INVALID');
    return real;
  } catch (e) {
    if (e instanceof PrivateDataRootError) throw e;
    return fail('DATA_ROOT_INVALID');
  }
}

const POWERSHELL = (): string => {
  const sys = process.env.SystemRoot ?? 'C:\\Windows';
  const abs = join(sys, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return existsSync(abs) ? abs : 'powershell.exe';
};

const PS_SCRIPT = `
$ErrorActionPreference = 'Stop'
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($env:MC_OP -eq 'init') {
  $p = $env:MC_PATH
  $acl = Get-Acl -LiteralPath $p
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
  $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
  $prop = [System.Security.AccessControl.PropagationFlags]::None
  foreach ($sidText in @($user, 'S-1-5-18')) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($sidText)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inh, $prop, 'Allow')
    $acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $p -AclObject $acl
}
$items = @()
foreach ($p in ($env:MC_PATHS -split '\\|')) {
  if ($p.Length -gt 0) {
    $acl = Get-Acl -LiteralPath $p
    $raw = New-Object System.Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(), 0)
    $index = 0
    # SDDL can abbreviate the local administrator as LA. Preserve each native
    # ACE's flags/rights/type, but compare its actual SID, never an alias allowlist.
    $sddl = [regex]::Replace($acl.Sddl, '\\(([^()]*)\\)', {
      param($match)
      $fields = $match.Groups[1].Value.Split(';')
      if ($fields.Length -ne 6 -or $index -ge $raw.DiscretionaryAcl.Count) { throw 'ACL_FORMAT' }
      $fields[5] = $raw.DiscretionaryAcl[$index].SecurityIdentifier.Value
      $script:index++
      '(' + ($fields -join ';') + ')'
    })
    if ($index -ne $raw.DiscretionaryAcl.Count) { throw 'ACL_FORMAT' }
    $items += [pscustomobject]@{ path = $p; sddl = $sddl }
  }
}
[pscustomobject]@{ user = $user; items = $items } | ConvertTo-Json -Compress -Depth 4
`;

interface AclSnapshot { user: string; items: Array<{ path: string; sddl: string }> }

function powershell(op: 'init' | 'read', paths: readonly string[]): AclSnapshot {
  if (process.platform !== 'win32') fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  let out: string;
  try {
    out = execFileSync(POWERSHELL(), ['-NoProfile', '-NonInteractive', '-Command', PS_SCRIPT], {
      // Windows PowerShell 5.1 must load its own in-box modules, even when the
      // parent is PowerShell 7. Do not search inherited/user module locations.
      env: { ...process.env, PSModulePath: join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'Modules'), MC_OP: op, MC_PATH: paths[0], MC_PATHS: paths.join('|') },
      windowsHide: true,
      shell: false,
      timeout: 30_000,
      maxBuffer: 64 * 1024,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const parsed = JSON.parse(out.trim()) as AclSnapshot;
    if (typeof parsed.user !== 'string' || !/^S-1-5-21(-\d+)+$/.test(parsed.user)) fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    const items = Array.isArray(parsed.items) ? parsed.items : [parsed.items as unknown as AclSnapshot['items'][number]];
    return { user: parsed.user, items };
  } catch (e) {
    if (e instanceof PrivateDataRootError) throw e;
    return fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  }
}

interface Ace { type: string; flags: string; rights: string; sid: string }

/** Parses the DACL section of an SDDL string. Returns undefined for anything it does not fully understand. */
function parseDacl(sddl: string): { protectedDacl: boolean; aces: Ace[] } | undefined {
  const m = /D:([A-Z]*)((?:\([^)]*\))*)/.exec(sddl);
  if (!m) return undefined;
  const aces: Ace[] = [];
  for (const a of m[2].matchAll(/\(([^)]*)\)/g)) {
    const f = a[1].split(';');
    if (f.length !== 6) return undefined;
    aces.push({ type: f[0], flags: f[1], rights: f[2], sid: f[5] === 'SY' ? SYSTEM_SID : f[5] });
  }
  return { protectedDacl: m[1].includes('P'), aces };
}

const FULL_CONTROL = new Set(['FA', '0x1f01ff']);

/** Directory rule: protected (nothing inherited) and exactly {user, SYSTEM} with full control. */
function directoryIsPrivate(sddl: string, user: string): boolean {
  const d = parseDacl(sddl);
  if (!d || !d.protectedDacl || d.aces.length === 0) return false;
  const seen = new Set<string>();
  for (const ace of d.aces) {
    if (ace.type !== 'A' || ace.flags.includes('ID')) return false;
    if (ace.sid !== user && ace.sid !== SYSTEM_SID) return false;
    if (!FULL_CONTROL.has(ace.rights)) return false;
    seen.add(ace.sid);
  }
  return seen.has(user) && seen.has(SYSTEM_SID);
}

/** File rule: only allow ACEs for {user, SYSTEM}; inheritance from the private directory is expected. */
function fileIsPrivate(sddl: string, user: string): boolean {
  const d = parseDacl(sddl);
  if (!d || d.aces.length === 0) return false;
  return d.aces.every((ace) => ace.type === 'A' && (ace.sid === user || ace.sid === SYSTEM_SID));
}

export function assertOrInitializePrivateDataRoot(input: { projectRoot: string; dataRoot: string }): PrivateDataRootResult {
  const { projectRoot, dataRoot } = input ?? ({} as never);
  if (typeof projectRoot !== 'string' || !isAbsolute(projectRoot) || typeof dataRoot !== 'string' || !isAbsolute(dataRoot)) fail('DATA_ROOT_INVALID');
  if (projectRoot.split(/[\\/]+/).includes('..') || dataRoot.split(/[\\/]+/).includes('..')) fail('DATA_ROOT_INVALID');

  const root = realDir(projectRoot);
  const dataParent = join(root, '.switchyard-data');
  const target = trimSep(normalize(dataRoot));
  // Strictly a child of <root>\.switchyard-data; the runtime-data tree itself is never the private root.
  if (target.length <= dataParent.length + 1 || !same(target.slice(0, dataParent.length + 1), dataParent + sep)) fail('DATA_ROOT_INVALID');

  if (!existsSync(dataParent)) mkdirSync(dataParent); // the runtime-data tree only; its ACL is left as inherited
  realDir(dataParent);

  const rel = target.slice(dataParent.length + 1).split(sep);
  let cur = dataParent;
  for (let i = 0; i < rel.length - 1; i += 1) {
    cur = join(cur, rel[i]);
    realDir(cur); // intermediate directories must already exist and be real; they are never created or changed
  }

  let created = false;
  if (!existsSync(target)) {
    try { mkdirSync(target); } catch { fail('DATA_ROOT_INVALID'); }
    created = true;
  }
  const canonical = realDir(target);

  if (created) powershell('init', [canonical]);
  const snap = powershell('read', [canonical]);
  const dirSddl = snap.items[0]?.sddl;
  if (typeof dirSddl !== 'string' || !directoryIsPrivate(dirSddl, snap.user)) fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  return {
    verified: true,
    canonicalDataRoot: canonical,
    verification: { created, method: 'DACL_EXACT_SET_USER_AND_SYSTEM', effectiveTokenIsolation: 'NOT_VERIFIED' },
  };
}

/** Verifies the directory and every file in it (database, WAL, SHM) after SQLite has created them. */
export function verifyPrivateDataFiles(canonicalDataRoot: string): void {
  const files = readdirSync(canonicalDataRoot, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(canonicalDataRoot, e.name));
  const snap = powershell('read', [canonicalDataRoot, ...files]);
  if (snap.items.length !== files.length + 1) fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  if (!directoryIsPrivate(snap.items[0].sddl, snap.user)) fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  for (const item of snap.items.slice(1)) {
    if (!fileIsPrivate(item.sddl, snap.user)) fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  }
}

/** A protected root may contain safely inherited private subdirectories (keys/run).
 * Check every descendant ACL without requiring inheritance to be disabled again. */
export function verifyPrivateDescendant(canonicalDataRoot:string, paths:readonly string[]):void {
  if(paths.length<1||paths.length>6)fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  for(const path of paths)if(!path.toLowerCase().startsWith((canonicalDataRoot+sep).toLowerCase()))fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  const snap=powershell('read',[canonicalDataRoot,...paths]);
  if(snap.items.length!==paths.length+1||!directoryIsPrivate(snap.items[0].sddl,snap.user))fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  for(const item of snap.items.slice(1))if(!fileIsPrivate(item.sddl,snap.user))fail('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
}
