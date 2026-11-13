import { execFileSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * C09 at-rest protection (SW-062).
 *
 *  - Windows DPAPI, CurrentUser scope, with a fixed application entropy: protects the installation secret and the data key so a copy of the private data root
 *    is useless to another Windows account or another machine. It does NOT protect against code already running as the same user (stated, not hidden).
 *  - AES-256-GCM sealing of capture snapshots and return targets with ONE random data key per private data root. Layout: [1 version][12 iv][16 tag][ciphertext].
 *
 * DPAPI is reached through the in-box Windows PowerShell 5.1 binary at its fixed System32 path (never PATH), hidden, no profile, input on stdin, no secret on the
 * command line. The protect/unprotect functions are injectable so non-Windows logic can be unit tested; production always uses the real one.
 */

export const DPAPI_ENTROPY = 'my-centcom.v1';
export const DATA_KEY_DIR = 'keys';
export const DATA_KEY_FILE = 'data-key.dpapi';
const SEAL_VERSION = 1;

export interface Dpapi {
  protect(plain: Buffer): Buffer;
  unprotect(sealed: Buffer): Buffer;
}

export class ProtectedSecretError extends Error {
  constructor(public readonly code: 'DPAPI_UNAVAILABLE' | 'DPAPI_FAILED' | 'KEY_INVALID' | 'SEAL_INVALID') {
    super(code);
    this.name = 'ProtectedSecretError';
  }
}

const powershell = (): string => join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

function dpapiCall(op: 'Protect' | 'Unprotect', input: Buffer): Buffer {
  if (process.platform !== 'win32') throw new ProtectedSecretError('DPAPI_UNAVAILABLE');
  const script = "$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;" +
    '$i=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());' +
    `$e=[Text.Encoding]::UTF8.GetBytes('${DPAPI_ENTROPY}');` +
    `[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::${op}($i,$e,[Security.Cryptography.DataProtectionScope]::CurrentUser))`;
  let out: string;
  try {
    out = execFileSync(powershell(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], {
      input: input.toString('base64'), windowsHide: true, shell: false, encoding: 'utf8', timeout: 30_000, stdio: ['pipe', 'pipe', 'ignore'],
    });
  } catch {
    throw new ProtectedSecretError('DPAPI_FAILED');
  }
  const b64 = out.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) throw new ProtectedSecretError('DPAPI_FAILED');
  return Buffer.from(b64, 'base64');
}

/** The real Windows DPAPI (CurrentUser). */
export const windowsDpapi: Dpapi = {
  protect: (plain) => dpapiCall('Protect', plain),
  unprotect: (sealed) => dpapiCall('Unprotect', sealed),
};

/** Existing SW105 PowerShell SecureString format, CurrentUser DPAPI, no application entropy.
 * Input/output stay on private pipes; neither ciphertext nor plaintext is ever an argv value. */
export function unprotectPowerShellSecret(sealed: Buffer): string {
  if (process.platform !== 'win32' || sealed.length > 32768) throw new ProtectedSecretError('DPAPI_UNAVAILABLE');
  const script = "$ErrorActionPreference='Stop';$s=ConvertTo-SecureString ([Console]::In.ReadToEnd().Trim());" +
    '$b=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s);try{[Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($b))}finally{[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b);$s.Dispose()}';
  try {
    const value = execFileSync(powershell(), ['-NoProfile','-NonInteractive','-Command',script], {input:sealed,encoding:'utf8',windowsHide:true,shell:false,timeout:10000,maxBuffer:8192,stdio:['pipe','pipe','ignore']}).trim();
    if (!value || value.length > 4096 || /[\r\n\0]/.test(value)) throw new Error();
    return value;
  } catch { throw new ProtectedSecretError('DPAPI_FAILED'); }
}

/** Seals and opens JSON values with one 32-byte key. Any tampering (bit flip, truncation, other key) fails closed with SEAL_INVALID. */
export class Sealer {
  constructor(private readonly key: Buffer) {
    if (!Buffer.isBuffer(key) || key.length !== 32) throw new ProtectedSecretError('KEY_INVALID');
  }

  seal(value: unknown): Uint8Array {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.key, iv);
    const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(value), 'utf8')), c.final()]);
    return new Uint8Array(Buffer.concat([Buffer.from([SEAL_VERSION]), iv, c.getAuthTag(), ct]));
  }

  open(sealed: Uint8Array): unknown {
    const b = Buffer.from(sealed);
    if (b.length < 1 + 12 + 16 + 1 || b[0] !== SEAL_VERSION) throw new ProtectedSecretError('SEAL_INVALID');
    try {
      const d = createDecipheriv('aes-256-gcm', this.key, b.subarray(1, 13));
      d.setAuthTag(b.subarray(13, 29));
      return JSON.parse(Buffer.concat([d.update(b.subarray(29)), d.final()]).toString('utf8'));
    } catch {
      throw new ProtectedSecretError('SEAL_INVALID');
    }
  }
}

/**
 * Loads (or, once, creates) the data key of one VERIFIED private data root. The key file lives in <dataRoot>\keys\ (created inside the private root, so it
 * inherits the exact {user, SYSTEM} DACL) and holds only the DPAPI blob. A blob that DPAPI refuses (another user, another machine, corruption) fails closed:
 * the key is never silently regenerated, because that would orphan existing sealed rows without telling anyone.
 */
export function loadOrCreateDataKey(dataRoot: string, dpapi: Dpapi = windowsDpapi): Buffer {
  const dir = join(dataRoot, DATA_KEY_DIR);
  const file = join(dir, DATA_KEY_FILE);
  if (existsSync(file)) {
    const key = dpapi.unprotect(readFileSync(file));
    if (key.length !== 32) throw new ProtectedSecretError('KEY_INVALID');
    return key;
  }
  mkdirSync(dir, { recursive: true });
  const key = randomBytes(32);
  writeFileSync(file, dpapi.protect(key), { flag: 'wx' });
  return key;
}

/** Lazily created sealer: DPAPI is only invoked the first time something must be sealed or opened. */
export function lazySealer(dataRoot: string, dpapi: Dpapi = windowsDpapi): () => Sealer {
  let s: Sealer | undefined;
  return () => (s ??= new Sealer(loadOrCreateDataKey(dataRoot, dpapi)));
}
