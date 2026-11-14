import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync, statSync, existsSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { join, isAbsolute, normalize, sep } from 'node:path';
import { RunIdSchema } from '@my-centcom/contracts';
import { isWindowsJobSupervisor, STDIN_MAX_BYTES, type SupervisionEvidence, type SupervisedChild, type WindowsJobSupervisor } from './windows/windowsJobSupervisor.js';

/**
 * C06 bounded subprocess host (B03-A). A provider-neutral, process-local MECHANISM.
 *
 * What it does: validates one request, spawns exactly one pinned executable with an argv array (shell:false,
 * windowsHide:true, detached:false), a brand-new explicit environment, bounded stdout/stderr, a timeout and
 * cancellation, and reports a truthful outcome.
 *
 * Executable identity (SW-044): the host is constructed with a TRUSTED expected SHA-256 of the pinned executable's
 * bytes. Every run streams the file through SHA-256 on one handle immediately before the spawn and refuses to spawn
 * on any mismatch, change of file identity or length, or change observed while reading. This is DEFENSE IN DEPTH
 * only: Node's spawn takes a path, so the interval between the last check and CreateProcess is NOT closed
 * (TOCTOU_NOT_VERIFIED), and a hash proves nothing about behavior, safety or authorization.
 *
 * What it is NOT: a sandbox. cwd, shell:false, windowsHide and the environment allowlist do NOT stop the child
 * from reading or writing anywhere the current user can. There is deliberately no "sandboxVerified" notion here.
 * Descendant processes are not tracked: processTreeTerminated is never reported true in this batch (see
 * ProcessHostResult). Output is untrusted data and is never logged by this module. This module has no durable
 * state, no HTTP, no authorization decision and no knowledge of any agent; its only legitimate future caller is a
 * trusted coordinator that already holds an independently verified executable and capability.
 *
 * Optional Windows Job supervision (SW-046): a trusted constructor may pass a WindowsJobSupervisor. The host then keeps all
 * of its own controls (validation, digest precheck, limits, timeout, cancel, single flight) and only delegates process
 * CREATION and tree cleanup to that supervisor. With it, ProcessHostResult.supervision carries separate observed
 * dimensions and processTreeTerminated may be true ONLY when the supervisor positively verified every tracked Job
 * member. Atomic image identity, filesystem confinement and private-database isolation stay NOT_VERIFIED.
 */

export type ProcessHostLimits = Readonly<{
  timeoutMs: number;
  maxStdoutBytes: number;
  maxStderrBytes: number;
  maxArgvBytes: number;
  maxArguments: number;
}>;

/**
 * SW-068: TRUSTED, in-process evidence sink (never part of a run request). The host reports each lifecycle fact and every output chunk AS IT HAPPENS, so evidence
 * survives a crash, timeout or kill. Calls are best-effort: an observer failure is swallowed and can never change the execution. A stage name beginning with FAILED_
 * records a problem without advancing the "last confirmed stage".
 */
export interface ProcessObserver {
  lifecycle(stage: string, data?: Record<string, string | number | boolean | null>): void;
  chunk(stream: 'stdout' | 'stderr', bytes: Uint8Array): void;
}

export type ProcessHostRequest = Readonly<{
  runId: string;
  executablePath: string;
  args: readonly string[];
  cwd: string;
  environment: Readonly<Record<string, string>>;
  /**
   * SW-052: approved UTF-8 text delivered once on a private stdin pipe, then EOF. Honoured only when the host was constructed with
   * stdin enabled; the bytes are exactly the UTF-8 encoding of this string (no newline conversion, no truncation).
   */
  stdinUtf8?: string;
}>;

/**
 * processTreeTerminated: this host observes only its direct child. It is `null` when no termination was needed or
 * when the direct child was reaped but descendants were not observed (the only truthful positive in B03-A), and
 * `false` when the direct child could not be confirmed terminated. It is never `true`.
 */
export type ProcessHostResult = Readonly<{
  runId: string;
  outcome: 'EXITED' | 'TIMEOUT' | 'CANCELLED' | 'SPAWN_FAILED' | 'OUTPUT_LIMIT_EXCEEDED' | 'SUPERVISION_FAILED';
  exitCode: number | null;
  signal: string | null;
  stdoutUtf8: string;
  stderrUtf8: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  processTreeTerminated: boolean | null;
  durationMs: number;
  /** Present only for runs created through a WindowsJobSupervisor. */
  supervision?: SupervisionEvidence;
}>;

export type ProcessHostErrorCode =
  | 'LAUNCH_AUTHORIZATION_REFUSED'
  | 'CONFIG_INVALID'
  | 'LIMITS_INVALID'
  | 'REQUEST_INVALID'
  | 'RUN_ID_INVALID'
  | 'EXECUTABLE_MISMATCH'
  | 'EXECUTABLE_DIGEST_MISMATCH'
  | 'EXECUTABLE_UNSTABLE'
  | 'CWD_NOT_APPROVED_ROOT'
  | 'ROOT_CHANGED'
  | 'ARGV_INVALID'
  | 'ENV_INVALID'
  | 'HOST_BUSY'
  | 'DUPLICATE_RUN_ID'
  | 'RUN_HISTORY_FULL'
  | 'STDIN_NOT_ENABLED'
  | 'STDIN_INVALID'
  | 'HOST_CLOSED'
  | 'SUPERVISOR_UNAVAILABLE'
  | 'UNSUPPORTED_PLATFORM';

/** Sanitized: only a fixed code, never a path, argument, environment value or output. */
export class ProcessHostError extends Error {
  constructor(public readonly code: ProcessHostErrorCode) {
    super(code);
    this.name = 'ProcessHostError';
  }
}

/**
 * SW-052: the largest per-run timeout a trusted constructor may configure. The DEFAULT stays 30 s; only the trusted owner (never a
 * request) can raise it, and never above this ceiling.
 */
export const MAX_PROCESS_HOST_TIMEOUT_MS = 120000;

export const DEFAULT_PROCESS_HOST_LIMITS: ProcessHostLimits = Object.freeze({
  timeoutMs: 30000,
  maxStdoutBytes: 1048576,
  maxStderrBytes: 1048576,
  maxArgvBytes: 16384,
  maxArguments: 64,
});

const WIN = process.platform === 'win32';
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
/** PRIVATE host rule; the shared RunIdSchema is only a non-empty string and is intentionally not changed. */
const HOST_RUN_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MAX_ENV_VALUE_BYTES = 2048;
const MAX_PATH_CHARS = 1024;
const MAX_RUN_HISTORY = 4096;
const MAX_EXECUTABLE_BYTES = 1024n * 1024n * 1024n;
const SHA256_HEX = /^[0-9a-fA-F]{64}$/;
const REQUEST_KEYS = new Set(['runId', 'executablePath', 'args', 'cwd', 'environment']);
/** SW-052: accepted ONLY by a host whose trusted constructor enabled stdin; otherwise any request carrying it is refused. */
const STDIN_REQUEST_KEY = 'stdinUtf8';
const KILL_ESCALATION_MS = 3000;
const PIPE_DRAIN_GRACE_MS = 1000;

const fail = (code: ProcessHostErrorCode): never => {
  throw new ProcessHostError(code);
};
const sameFs = (a: string, b: string): boolean => (WIN ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => (p.length > 3 ? p.replace(new RegExp(`\\${sep}+$`), '') : p);

function resolveLimits(over: unknown): ProcessHostLimits {
  if (over === undefined) return DEFAULT_PROCESS_HOST_LIMITS;
  if (over === null || typeof over !== 'object' || Array.isArray(over)) return fail('LIMITS_INVALID');
  const out: Record<string, number> = { ...DEFAULT_PROCESS_HOST_LIMITS };
  const defaults = DEFAULT_PROCESS_HOST_LIMITS as unknown as Record<string, number>;
  for (const [key, value] of Object.entries(over as Record<string, unknown>)) {
    if (!Object.prototype.hasOwnProperty.call(defaults, key)) return fail('LIMITS_INVALID');
    if (value === undefined) continue;
    const ceiling = key === 'timeoutMs' ? MAX_PROCESS_HOST_TIMEOUT_MS : defaults[key];
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > ceiling) return fail('LIMITS_INVALID');
    out[key] = value;
  }
  return Object.freeze(out) as unknown as ProcessHostLimits;
}

function cleanPath(p: unknown, code: ProcessHostErrorCode): string {
  if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PATH_CHARS || CONTROL.test(p) || LONE_SURROGATE.test(p)) return fail(code);
  if (!isAbsolute(p)) return fail(code);
  if (WIN && !/^[A-Za-z]:[\\/]/.test(p)) return fail(code); // rejects UNC, device (\\?\) and drive-relative forms
  const parts = p.split(/[\\/]+/);
  if (parts.includes('..') || parts.includes('.')) return fail(code);
  return p;
}

/** Existing, real (non-link, non-junction, no short-name alias) directory or regular file; returns the canonical path. */
function canonicalReal(p: unknown, kind: 'dir' | 'file', code: ProcessHostErrorCode): string {
  const s = cleanPath(p, code);
  try {
    const st = lstatSync(s);
    if (st.isSymbolicLink()) return fail(code);
    if (kind === 'dir' ? !st.isDirectory() : !st.isFile()) return fail(code);
    const real = trimSep(realpathSync.native(s));
    if (!sameFs(real, trimSep(normalize(s)))) return fail(code);
    return real;
  } catch (e) {
    if (e instanceof ProcessHostError) throw e;
    return fail(code);
  }
}

const identityOf = (p: string): string => {
  const st = statSync(p, { bigint: true });
  return `${st.dev}:${st.ino}:${st.size}`;
};

interface PinnedFileIdentity { dev: bigint; ino: bigint; size: bigint }

const pinnedIdentityOf = (p: string): PinnedFileIdentity => {
  const st = statSync(p, { bigint: true });
  return { dev: st.dev, ino: st.ino, size: st.size };
};

/**
 * Streams the pinned executable through SHA-256 on ONE handle and fails closed unless: the handle names the pinned file
 * (device, file id, length), the byte count equals that length, size/file id/mtime are unchanged after reading, the path
 * still names the same file, and the digest equals the trusted expected digest (constant-time compare).
 */
async function verifyExecutableContent(path: string, pinned: PinnedFileIdentity, expected: Buffer): Promise<void> {
  let fh: Awaited<ReturnType<typeof open>> | undefined;
  try {
    fh = await open(path, 'r');
    const before = await fh.stat({ bigint: true });
    if (!before.isFile() || before.dev !== pinned.dev || before.ino !== pinned.ino || before.size !== pinned.size) return fail('EXECUTABLE_MISMATCH');
    if (before.size > MAX_EXECUTABLE_BYTES) return fail('EXECUTABLE_UNSTABLE');
    const hash = createHash('sha256');
    const buf = Buffer.allocUnsafe(1 << 20);
    let total = 0n;
    for (;;) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      total += BigInt(bytesRead);
      if (total > before.size) return fail('EXECUTABLE_UNSTABLE');
      hash.update(buf.subarray(0, bytesRead));
    }
    const after = await fh.stat({ bigint: true });
    if (total !== before.size || after.size !== before.size || after.ino !== before.ino || after.dev !== before.dev || after.mtimeNs !== before.mtimeNs) return fail('EXECUTABLE_UNSTABLE');
    const atPath = lstatSync(path, { bigint: true });
    if (atPath.ino !== before.ino || atPath.dev !== before.dev) return fail('EXECUTABLE_MISMATCH');
    const digest = hash.digest();
    if (digest.length !== expected.length || !timingSafeEqual(digest, expected)) return fail('EXECUTABLE_DIGEST_MISMATCH');
  } catch (e) {
    if (e instanceof ProcessHostError) throw e;
    return fail('EXECUTABLE_UNSTABLE');
  } finally {
    try { await fh?.close(); } catch { /* already closed */ }
  }
}

function validateRunId(value: unknown): string {
  const parsed = RunIdSchema.safeParse(value);
  if (!parsed.success) return fail('RUN_ID_INVALID');
  const id = parsed.data as string;
  if (!HOST_RUN_ID.test(id)) return fail('RUN_ID_INVALID');
  return id;
}

function validateArgs(args: unknown, limits: ProcessHostLimits): string[] {
  if (!Array.isArray(args) || args.length > limits.maxArguments) return fail('ARGV_INVALID');
  let bytes = 0;
  const out: string[] = [];
  for (const a of args as unknown[]) {
    if (typeof a !== 'string' || CONTROL.test(a) || LONE_SURROGATE.test(a)) return fail('ARGV_INVALID');
    bytes += Buffer.byteLength(a, 'utf8') + 1; // UTF-8 bytes plus one separator each
    if (bytes > limits.maxArgvBytes) return fail('ARGV_INVALID');
    out.push(a);
  }
  return out;
}

const ENV_KEYS = new Set(['systemroot', 'windir', 'temp', 'tmp', 'path']);

/**
 * Brand-new environment from an explicit allowlist. Nothing is inherited from process.env. Unknown keys (which
 * covers every credential, token, home, configuration and vendor variable), duplicates differing only by case,
 * non-strings and control characters are rejected. SystemRoot/WINDIR must be this machine's own; TEMP/TMP must be
 * real directories (their containment in a task-owned scratch root is the trusted caller's duty, not provable here);
 * PATH may list only the pinned executable's directory and System32.
 */
function buildEnvironment(env: unknown, exeDir: string): Record<string, string> {
  if (env === null || typeof env !== 'object' || Array.isArray(env)) return fail('ENV_INVALID');
  const proto = Object.getPrototypeOf(env);
  if (proto !== Object.prototype && proto !== null) return fail('ENV_INVALID');
  const keys = Object.keys(env as Record<string, unknown>);
  if (keys.length > ENV_KEYS.size) return fail('ENV_INVALID');
  const seen = new Set<string>();
  const out: Record<string, string> = {};
  const hostRoot = process.env.SystemRoot ?? process.env.windir ?? process.env.WINDIR;
  for (const key of keys) {
    const lower = key.toLowerCase();
    if (!ENV_KEYS.has(lower) || seen.has(lower)) return fail('ENV_INVALID');
    seen.add(lower);
    const value = (env as Record<string, unknown>)[key];
    if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > MAX_ENV_VALUE_BYTES || CONTROL.test(value) || LONE_SURROGATE.test(value)) return fail('ENV_INVALID');
    if (lower === 'systemroot' || lower === 'windir') {
      if (typeof hostRoot !== 'string') return fail('ENV_INVALID');
      if (!sameFs(canonicalReal(value, 'dir', 'ENV_INVALID'), trimSep(normalize(hostRoot)))) return fail('ENV_INVALID');
    } else if (lower === 'temp' || lower === 'tmp') {
      canonicalReal(value, 'dir', 'ENV_INVALID');
    } else {
      const allowed = [exeDir];
      if (typeof hostRoot === 'string') allowed.push(join(hostRoot, 'System32'));
      for (const entry of value.split(WIN ? ';' : ':')) {
        if (entry.length === 0 || !allowed.some((a) => sameFs(trimSep(normalize(entry)), trimSep(normalize(a))))) return fail('ENV_INVALID');
      }
    }
    out[key] = value;
  }
  return out;
}

/** UTF-8 decode of an already bounded buffer; a cut that splits a multi-byte sequence drops the partial tail. */
function decodeBounded(chunks: Buffer[], truncated: boolean): string {
  let buf = Buffer.concat(chunks);
  if (truncated) {
    let i = buf.length - 1;
    let back = 0;
    while (i >= 0 && back < 3 && (buf[i] & 0xc0) === 0x80) { i -= 1; back += 1; }
    if (i >= 0 && buf[i] >= 0xc0) {
      const need = buf[i] >= 0xf0 ? 4 : buf[i] >= 0xe0 ? 3 : 2;
      if (buf.length - i < need) buf = buf.subarray(0, i);
    }
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(buf);
}

/**
 * Trusted runtime environment (SW-048). A trusted in-process owner may approve a small, fixed set of EXTRA environment
 * entries at construction time (for example a scratch-isolated per-process home directory that a CLI needs to start). It is
 * not part of the run request: the request schema and its environment allowlist are unchanged, and a request can never
 * add, replace or shadow one of these entries (a case-insensitive collision is ENV_INVALID).
 *
 * Every entry is validated when the host is built AND again before each run: the name must be a plain identifier that is
 * not request-controlled, not a loader/interpreter/shell/home hook and not credential-shaped; the value must be either the
 * machine's own SystemDrive or an existing canonical directory (no link, junction, short-name alias) that lies inside a
 * trusted containment root. Nothing is read from the process environment except the machine's own SystemDrive/SystemRoot.
 * The OS may still add variables of its own to a child; this host cannot remove those and does not claim to.
 */
const TRUSTED_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const TRUSTED_ENV_MAX_ENTRIES = 6;
const TRUSTED_ENV_RESERVED = new Set([
  'systemroot', 'windir', 'temp', 'tmp', 'path', 'pathext', 'comspec', 'psmodulepath', 'prompt', 'home', 'homedrive', 'homepath', 'userprofile',
  'username', 'userdomain', 'logonserver', 'programdata', 'programfiles', 'allusersprofile', 'public', 'computername',
  'java_tool_options', '_java_options', 'jdk_java_options', 'pythonstartup', 'pythonpath', 'pythonhome', 'perl5opt', 'perllib', 'rubyopt', 'rubylib',
  'electron_run_as_node', 'ld_preload', 'ld_library_path', 'dyld_insert_libraries', 'cmd',
]);
const TRUSTED_ENV_DENY = [/^node_/i, /^npm_/i, /^git_/i, /^dyld_/i, /^ld_/i, /token|secret|passw|credential|api_?key|bearer|approval|pairing|cookie|session/i];

interface TrustedEnvEntry { key: string; value: string; kind: 'drive' | 'dir' | 'file'; sha256?: string }
interface TrustedEnv { root: string; entries: readonly TrustedEnvEntry[] }

const within = (path: string, root: string): boolean => sameFs(path, root) || (WIN ? path.toLowerCase().startsWith((root + sep).toLowerCase()) : path.startsWith(root + sep));

function hostSystemDrive(): string | undefined {
  const d = process.env.SystemDrive ?? (typeof process.env.SystemRoot === 'string' ? process.env.SystemRoot.slice(0, 2) : undefined);
  return typeof d === 'string' && /^[A-Za-z]:$/.test(d) ? d : undefined;
}

function validateTrustedEnvironment(cfg: unknown): TrustedEnv | undefined {
  if (cfg === undefined) return undefined;
  if (cfg === null || typeof cfg !== 'object' || Array.isArray(cfg)) return fail('CONFIG_INVALID');
  const proto = Object.getPrototypeOf(cfg);
  if (proto !== Object.prototype && proto !== null) return fail('CONFIG_INVALID');
  const top = Object.keys(cfg as Record<string, unknown>);
  // SW-069: an optional third key, `files`, names PINNED FILE values (for example a CA bundle path): name -> { path, sha256 }. The file must be an existing regular, non-link file of at
  // most 2 MiB whose SHA-256 equals the pinned digest, and is re-hashed before EVERY run.
  if (!(top.length === 2 || (top.length === 3 && top.includes('files'))) || !top.includes('containmentRoot') || !top.includes('entries')) return fail('CONFIG_INVALID');
  const root = canonicalReal((cfg as { containmentRoot: unknown }).containmentRoot, 'dir', 'CONFIG_INVALID');
  const raw = (cfg as { entries: unknown }).entries;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return fail('CONFIG_INVALID');
  const rproto = Object.getPrototypeOf(raw);
  if (rproto !== Object.prototype && rproto !== null) return fail('CONFIG_INVALID');
  const keys = Object.keys(raw as Record<string, unknown>);
  if (keys.length === 0 || keys.length > TRUSTED_ENV_MAX_ENTRIES) return fail('CONFIG_INVALID');
  const seen = new Set<string>();
  const entries: TrustedEnvEntry[] = [];
  for (const key of keys) {
    const lower = key.toLowerCase();
    if (!TRUSTED_ENV_NAME.test(key) || seen.has(lower)) return fail('CONFIG_INVALID');
    seen.add(lower);
    if (lower !== 'systemdrive' && (TRUSTED_ENV_RESERVED.has(lower) || TRUSTED_ENV_DENY.some((re) => re.test(key)))) return fail('CONFIG_INVALID');
    const value = (raw as Record<string, unknown>)[key];
    if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > MAX_ENV_VALUE_BYTES || CONTROL.test(value) || LONE_SURROGATE.test(value)) return fail('CONFIG_INVALID');
    if (lower === 'systemdrive') {
      const d = hostSystemDrive();
      if (d === undefined || value.toLowerCase() !== d.toLowerCase()) return fail('CONFIG_INVALID'); // a reference to the real runtime, never a substitute
      entries.push({ key, value, kind: 'drive' });
    } else {
      const real = canonicalReal(value, 'dir', 'CONFIG_INVALID');
      if (!within(real, root) || value.includes(';')) return fail('CONFIG_INVALID');
      entries.push({ key, value: real, kind: 'dir' });
    }
  }
  const filesRaw = (cfg as { files?: unknown }).files;
  if (filesRaw !== undefined) {
    if (filesRaw === null || typeof filesRaw !== 'object' || Array.isArray(filesRaw)) return fail('CONFIG_INVALID');
    const fproto = Object.getPrototypeOf(filesRaw);
    if (fproto !== Object.prototype && fproto !== null) return fail('CONFIG_INVALID');
    for (const [key, spec] of Object.entries(filesRaw as Record<string, unknown>)) {
      const lower = key.toLowerCase();
      if (!TRUSTED_ENV_NAME.test(key) || seen.has(lower) || TRUSTED_ENV_RESERVED.has(lower) || TRUSTED_ENV_DENY.some((re) => re.test(key))) return fail('CONFIG_INVALID');
      seen.add(lower);
      if (spec === null || typeof spec !== 'object' || Array.isArray(spec)) return fail('CONFIG_INVALID');
      const sk = Object.keys(spec as Record<string, unknown>);
      const sp = (spec as { path?: unknown }).path; const sd = (spec as { sha256?: unknown }).sha256;
      if (sk.length !== 2 || typeof sd !== 'string' || !/^[a-f0-9]{64}$/.test(sd)) return fail('CONFIG_INVALID');
      const real = canonicalReal(sp, 'file', 'CONFIG_INVALID');
      if (!pinnedFileOk(real, sd)) return fail('CONFIG_INVALID');
      entries.push({ key, value: real, kind: 'file', sha256: sd });
    }
  }
  return Object.freeze({ root, entries: Object.freeze(entries.map((e) => Object.freeze(e))) });
}

/** A pinned file value: regular, not a link, at most 2 MiB, SHA-256 equals the pin. Read synchronously (small files only). */
function pinnedFileOk(path: string, sha256: string): boolean {
  try {
    const st = lstatSync(path);
    if (!st.isFile() || st.isSymbolicLink() || st.size < 1 || st.size > 2 * 1024 * 1024) return false;
    return createHash('sha256').update(readFileSync(path)).digest('hex') === sha256;
  } catch { return false; }
}

/**
 * Exact-bytes policy for delivered input. Empty input, a NUL, a lone surrogate (which would silently become U+FFFD in UTF-8), or more than
 * the smaller of the host's and the shared ceiling is refused; every other character, including CR, LF, tab, quotes, backslashes, code
 * fences and any Unicode, is allowed and preserved byte for byte.
 */
function validateStdin(v: unknown, maxBytes: number): Buffer {
  if (typeof v !== 'string' || v.length === 0 || LONE_SURROGATE.test(v) || v.includes('\u0000')) return fail('STDIN_INVALID');
  const b = Buffer.from(v, 'utf8');
  if (b.length < 1 || b.length > maxBytes) return fail('STDIN_INVALID');
  return b;
}

type ChildLike = Pick<ChildProcess, 'stdout' | 'stderr' | 'once' | 'removeAllListeners' | 'kill'>;

interface ActiveRun {
  runId: string;
  /** True only when this call set the termination cause (first cause wins). */
  requestKill: (why: 'CANCELLED') => boolean;
  done: Promise<void>;
}

export function createBoundedProcessHost(config: {
  /** Reviewed registration literals, never part of a process request. Loader and credential hooks remain refused. */
  reviewedEnvironment?: Readonly<Record<string,string>>;
  approvedProjectRoot: string;
  approvedExecutablePath: string;
  /** TRUSTED expected SHA-256 (64 hex digits) of the pinned executable's bytes. Never taken from a run request. */
  approvedExecutableSha256: string;
  limits?: Partial<ProcessHostLimits>;
  /** TRUSTED, in-process only; never derived from a run request. Absent = the original plain spawn behavior. */
  supervisor?: WindowsJobSupervisor;
  /** TRUSTED, in-process only (SW-048): fixed extra environment entries; see validateTrustedEnvironment. Absent = unchanged behavior. */
  trustedEnvironment?: { containmentRoot: string; entries: Readonly<Record<string, string>> };
  /** TRUSTED, in-process only (SW-052): enables bounded stdin delivery; requires a supervisor. Absent = a request carrying stdin is refused. */
  stdin?: { maxBytes: number };
  /** TRUSTED (SW-068): incremental evidence sink; see ProcessObserver. */
  observer?: ProcessObserver;
  /** Trusted synchronous last-moment admission hook; never part of a process request. */
  beforeLaunch?: () => boolean;
}): {
  run(request: ProcessHostRequest): Promise<ProcessHostResult>;
  cancel(runId: string): Promise<boolean>;
  close(): Promise<void>;
} {
  if (config === null || typeof config !== 'object') fail('CONFIG_INVALID');
  const limits = resolveLimits(config.limits);
  const observer = config.observer;
  const obsLife = (stage: string, data?: Record<string, string | number | boolean | null>): void => { try { observer?.lifecycle(stage, data); } catch { /* evidence is best-effort */ } };
  const obsChunk = (stream: 'stdout' | 'stderr', b: Buffer): void => { try { observer?.chunk(stream, b); } catch { /* evidence is best-effort */ } };
  const supervisor = config.supervisor;
  if (supervisor !== undefined && !WIN) fail('UNSUPPORTED_PLATFORM');
  if (supervisor !== undefined && !isWindowsJobSupervisor(supervisor)) fail('CONFIG_INVALID');
  const rootCanon = canonicalReal(config.approvedProjectRoot, 'dir', 'CONFIG_INVALID');
  if (!existsSync(join(rootCanon, '.git'))) fail('CONFIG_INVALID');
  const exeCanon = canonicalReal(config.approvedExecutablePath, 'file', 'CONFIG_INVALID');
  if (typeof config.approvedExecutableSha256 !== 'string' || !SHA256_HEX.test(config.approvedExecutableSha256)) fail('CONFIG_INVALID');
  const expectedDigest = Buffer.from(config.approvedExecutableSha256, 'hex'); // immutable for the host lifetime
  const exeIdentity = identityOf(exeCanon);
  const exePinned = pinnedIdentityOf(exeCanon);
  const exeDir = trimSep(normalize(join(exeCanon, '..')));
  const trustedEnv = validateTrustedEnvironment(config.trustedEnvironment); // frozen copy; later mutation of config has no effect
  const reviewedEnvironment=Object.freeze({...config.reviewedEnvironment});
  if(Object.keys(reviewedEnvironment).length>16)fail('CONFIG_INVALID');
  for(const [key,value] of Object.entries(reviewedEnvironment))if(!TRUSTED_ENV_NAME.test(key)||TRUSTED_ENV_RESERVED.has(key.toLowerCase())||/^(node_|npm_|dyld_|ld_)/i.test(key)||/token|secret|passw|credential|api_?key|bearer|approval|pairing|cookie|session/i.test(key)||typeof value!=='string'||!value||value.length>1024||CONTROL.test(value)||LONE_SURROGATE.test(value))fail('CONFIG_INVALID');
  let stdinMax = 0; // 0 = stdin not enabled
  if (config.stdin !== undefined) {
    const c = config.stdin as unknown;
    if (c === null || typeof c !== 'object' || Object.keys(c as object).length !== 1 || !supervisor) return fail('CONFIG_INVALID');
    const mb = (c as { maxBytes?: unknown }).maxBytes;
    if (typeof mb !== 'number' || !Number.isSafeInteger(mb) || mb < 1 || mb > STDIN_MAX_BYTES) return fail('CONFIG_INVALID');
    stdinMax = mb;
  }

  const used = new Set<string>();
  let active: ActiveRun | undefined;
  let closed = false;
  let closePromise: Promise<void> | undefined;

  /** Merges the frozen trusted entries after re-validating them against the live filesystem; a request key can never collide. */
  function withTrustedEnvironment(base: Record<string, string>): Record<string, string> {
    for(const [key,value] of Object.entries(reviewedEnvironment)){
      if(Object.keys(base).some(k=>k.toLowerCase()===key.toLowerCase()))return fail('ENV_INVALID');
      base[key]=value;
    }
    if(supervisor&&Object.keys(base).length>8)return fail('ENV_INVALID');
    if (!trustedEnv) return base;
    const rootNow = canonicalReal(trustedEnv.root, 'dir', 'ENV_INVALID');
    if (!sameFs(rootNow, trustedEnv.root)) return fail('ENV_INVALID');
    const out: Record<string, string> = { ...base };
    const present = new Set(Object.keys(base).map((k) => k.toLowerCase()));
    for (const e of trustedEnv.entries) {
      if (present.has(e.key.toLowerCase())) return fail('ENV_INVALID');
      if (e.kind === 'dir') {
        const real = canonicalReal(e.value, 'dir', 'ENV_INVALID');
        if (!sameFs(real, e.value) || !within(real, rootNow)) return fail('ENV_INVALID');
      } else if (e.kind === 'file') {
        // SW-069: a missing, replaced, modified, linked or unreadable pinned file stops the launch (fail closed) - no process exists yet.
        if (!pinnedFileOk(e.value, e.sha256 as string)) return fail('ENV_INVALID');
      }
      out[e.key] = e.value;
    }
    if (supervisor && Object.keys(out).length > 8) return fail('ENV_INVALID'); // the Windows helper accepts at most 8 entries
    return out;
  }

  function run(request: ProcessHostRequest): Promise<ProcessHostResult> {
    // Everything up to the spawn is synchronous, so the single-flight slot is taken atomically.
    try {
      return start(request);
    } catch (e) {
      return Promise.reject(e);
    }
  }

  function start(request: ProcessHostRequest): Promise<ProcessHostResult> {
    if (closed) return fail('HOST_CLOSED');
    if (request === null || typeof request !== 'object' || Array.isArray(request)) return fail('REQUEST_INVALID');
    // The expected digest is trusted configuration. A request that carries any key beyond the five known ones (for
    // example an attempted digest override) is refused outright.
    for (const key of Object.keys(request)) {
      if (key === STDIN_REQUEST_KEY) { if (stdinMax === 0) return fail('STDIN_NOT_ENABLED'); continue; }
      if (!REQUEST_KEYS.has(key)) return fail('REQUEST_INVALID');
    }
    const runId = validateRunId(request.runId);
    if (used.has(runId) || active?.runId === runId) return fail('DUPLICATE_RUN_ID');
    if (active) return fail('HOST_BUSY');
    if (used.size >= MAX_RUN_HISTORY) return fail('RUN_HISTORY_FULL');

    const exe = canonicalReal(request.executablePath, 'file', 'EXECUTABLE_MISMATCH');
    if (!sameFs(exe, exeCanon) || identityOf(exe) !== exeIdentity) return fail('EXECUTABLE_MISMATCH');
    if (!sameFs(canonicalReal(config.approvedProjectRoot, 'dir', 'ROOT_CHANGED'), rootCanon)) return fail('ROOT_CHANGED');
    const cwd = canonicalReal(request.cwd, 'dir', 'CWD_NOT_APPROVED_ROOT');
    if (!sameFs(cwd, rootCanon)) return fail('CWD_NOT_APPROVED_ROOT');
    const args = validateArgs(request.args, limits);
    const env = withTrustedEnvironment(buildEnvironment(request.environment, exeDir));
    let stdinBytes: Buffer | undefined;
    if (request.stdinUtf8 !== undefined) {
      stdinBytes = validateStdin(request.stdinUtf8, stdinMax);
      // Dry-run the helper request now so an input that cannot be carried is refused BEFORE the slot and before any process.
      try { (supervisor as WindowsJobSupervisor).checkLaunchRequest({ exe, sha256: config.approvedExecutableSha256, cwd, args, env, stdin: stdinBytes }); } catch { return fail('STDIN_INVALID'); }
    }

    // Single-flight slot is taken NOW, synchronously, before the asynchronous content check below.
    const startedAt = process.hrtime.bigint();
    const elapsedMs = (): number => Number((process.hrtime.bigint() - startedAt) / 1000000n);
    let resolveDone: () => void = () => undefined;
    const done = new Promise<void>((r) => { resolveDone = r; });
    let preCancelled = false;
    const ctl: ActiveRun = {
      runId,
      done,
      // Until the child exists, a cancel or close only records the intent; the pending run then ends without a spawn.
      requestKill: () => { if (preCancelled) return false; preCancelled = true; return true; },
    };
    active = ctl;
    const release = (): void => {
      if (active === ctl) active = undefined;
      resolveDone();
    };

    const launch = (): Promise<ProcessHostResult> => {

    const out = { chunks: [] as Buffer[], len: 0, truncated: false };
    const err = { chunks: [] as Buffer[], len: 0, truncated: false };
    let cause: 'TIMEOUT' | 'CANCELLED' | 'OUTPUT_LIMIT_EXCEEDED' | undefined;
    let killIssued = false;
    let spawned = false;
    let spawnFailed = false;
    let exited = false;
    let exitCode: number | null = null;
    let exitSignal: string | null = null;
    let settled = false;
    let child: ChildLike | undefined;
    let supervised: SupervisedChild | undefined;
    const timers = new Set<NodeJS.Timeout>();

    return new Promise<ProcessHostResult>((resolve) => {
      const finish = (): void => {
        if (settled) return;
        settled = true;
        for (const t of timers) clearTimeout(t);
        timers.clear();
        try { child?.stdout?.destroy(); child?.stderr?.destroy(); } catch { /* already closed */ }
        child?.removeAllListeners('exit');
        child?.removeAllListeners('close');
        let outcome: ProcessHostResult['outcome'];
        const sev = supervised?.evidence();
        const completedByItself = cause === undefined || (cause !== 'OUTPUT_LIMIT_EXCEEDED' && exited && exitSignal === null && exitCode === 0);
        if (spawnFailed && cause === 'CANCELLED' && sev?.helperFailureCode === 'CANCELLED_BEFORE_RESUME') outcome = 'CANCELLED'; // the supervisor aborted before the target could run
        else if (spawnFailed) outcome = 'SPAWN_FAILED';
        // A broken supervision stream, or a run that "completed" while its process tree could not be positively confirmed gone,
        // is never reported as a plain success.
        else if (sev && sev.processLaunched && (sev.protocol !== 'OK' || (completedByItself && !sev.knownTreeTerminatedAndChecked))) outcome = 'SUPERVISION_FAILED';
        else if (completedByItself) outcome = 'EXITED';
        else outcome = cause as Exclude<typeof cause, undefined>;
        const result: ProcessHostResult = Object.freeze({
          runId,
          outcome,
          exitCode: spawnFailed ? null : exitCode,
          signal: spawnFailed ? null : exitSignal,
          stdoutUtf8: decodeBounded(out.chunks, out.truncated),
          stderrUtf8: decodeBounded(err.chunks, err.truncated),
          stdoutTruncated: out.truncated,
          stderrTruncated: err.truncated,
          processTreeTerminated: sev
            ? (sev.processLaunched ? sev.knownTreeTerminatedAndChecked : null)
            : (killIssued ? (exited ? null : false) : null),
          durationMs: elapsedMs(),
          ...(sev ? { supervision: sev } : {}),
        });
        obsLife('HOST_SETTLED', { outcome, exitCode: result.exitCode, signal: result.signal, tree: String(result.processTreeTerminated), stdin: sev ? sev.stdinStatus : 'NOT_SUPERVISED', protocol: sev ? sev.protocol : 'NONE', helperFailure: sev?.helperFailureCode ?? null, stdoutTruncated: out.truncated, stderrTruncated: err.truncated, durationMs: result.durationMs });
        if (active?.runId === runId) active = undefined;
        resolve(result);
        resolveDone();
      };

      const issueKill = (why: 'TIMEOUT' | 'CANCELLED' | 'OUTPUT_LIMIT_EXCEEDED'): boolean => {
        if (cause !== undefined || exited || settled) return false;
        cause = why;
        killIssued = true;
        obsLife('FAILED_KILL_ISSUED', { cause: why, elapsedMs: elapsedMs() });
        try { child?.kill(); } catch { /* the exit/close events decide the outcome */ }
        const escalate = setTimeout(() => {
          if (exited || settled) return;
          try { child?.kill('SIGKILL'); } catch { /* ignored */ }
          const giveUp = setTimeout(() => finish(), KILL_ESCALATION_MS); // direct child still not confirmed gone
          timers.add(giveUp);
        }, KILL_ESCALATION_MS);
        timers.add(escalate);
        return true;
      };

      const collect = (s: typeof out, limit: number, which: 'stdout' | 'stderr') => (chunk: Buffer): void => {
        if (!s.truncated) obsChunk(which, chunk.length > limit - s.len ? chunk.subarray(0, Math.max(0, limit - s.len)) : chunk);
        if (s.truncated) return;
        const room = limit - s.len;
        if (chunk.length > room) {
          if (room > 0) s.chunks.push(chunk.subarray(0, room));
          s.len = limit;
          s.truncated = true;
          issueKill('OUTPUT_LIMIT_EXCEEDED');
        } else {
          s.chunks.push(chunk);
          s.len += chunk.length;
        }
      };

      ctl.requestKill = (why) => issueKill(why);

      obsLife('HOST_ACCEPTED', { stdinBytes: stdinBytes ? stdinBytes.length : 0, timeoutMs: limits.timeoutMs, supervised: supervisor !== undefined });
      try {
        if (supervisor) {
          supervised = supervisor.spawn({ exe, sha256: config.approvedExecutableSha256, cwd, args, env, ...(stdinBytes ? { stdin: stdinBytes } : {}) });
          child = supervised as unknown as ChildLike;
        } else {
          child = spawn(exe, args, {
            cwd,
            env,
            shell: false,
            windowsHide: true,
            detached: false,
            stdio: ['ignore', 'pipe', 'pipe'],
          });
        }
      } catch (e) {
        spawnFailed = true;
        obsLife('FAILED_SPAWN', { code: String((e as { code?: unknown })?.code ?? (e as Error)?.name ?? 'THROWN').slice(0, 40), phase: 'SYNC' });
        finish();
        return;
      }
      obsLife('SPAWN_REQUESTED');
      const c = child;
      c.once('spawn', () => { spawned = true; obsLife('PROCESS_SPAWNED'); });
      c.once('error', (e: unknown) => {
        obsLife('FAILED_SPAWN', { code: String((e as { code?: unknown })?.code ?? 'ERROR').slice(0, 40), phase: spawned ? 'AFTER_SPAWN' : 'ASYNC' });
        if (!spawned) { spawnFailed = true; finish(); }
      });
      c.stdout?.on('data', collect(out, limits.maxStdoutBytes, 'stdout'));
      c.stderr?.on('data', collect(err, limits.maxStderrBytes, 'stderr'));
      c.stdout?.on('error', () => undefined);
      c.stderr?.on('error', () => undefined);
      c.once('exit', (code, signal) => {
        obsLife('PROCESS_EXITED', { code: code ?? null, signal: signal ?? null, elapsedMs: elapsedMs() });
        exited = true;
        exitCode = code;
        exitSignal = signal;
        timers.add(setTimeout(() => finish(), PIPE_DRAIN_GRACE_MS)); // a descendant holding a pipe cannot hold the result
      });
      c.once('close', () => finish());
      timers.add(setTimeout(() => { issueKill('TIMEOUT'); }, limits.timeoutMs));
    });
    };

    return (async (): Promise<ProcessHostResult> => {
      let verdict: ProcessHostErrorCode | undefined;
      try {
        await verifyExecutableContent(exeCanon, exePinned, expectedDigest);
      } catch (e) {
        verdict = e instanceof ProcessHostError ? e.code : 'EXECUTABLE_UNSTABLE';
      }
      if (verdict === undefined && supervisor) {
        // Fail closed: an unbuilt, changed or unverifiable helper never falls back to a plain spawn.
        try { await supervisor.verifyHelper(); } catch { verdict = 'SUPERVISOR_UNAVAILABLE'; }
      }
      if (preCancelled || closed) {
        // A cancel or close arrived before any child existed: a truthful non-launch outcome, and no later spawn.
        used.add(runId);
        const result: ProcessHostResult = Object.freeze({
          runId, outcome: 'CANCELLED' as const, exitCode: null, signal: null, stdoutUtf8: '', stderrUtf8: '',
          stdoutTruncated: false, stderrTruncated: false, processTreeTerminated: null, durationMs: elapsedMs(),
        });
        release();
        return result;
      }
      if (verdict === undefined) {
        // Immediately before the spawn: re-check path, file identity and approved root once more (synchronous).
        try {
          // Uses the path captured at validation time, not the caller's (mutable) request object.
          const again = canonicalReal(exe, 'file', 'EXECUTABLE_MISMATCH');
          if (!sameFs(again, exeCanon) || identityOf(again) !== exeIdentity) verdict = 'EXECUTABLE_MISMATCH';
          else if (!sameFs(canonicalReal(config.approvedProjectRoot, 'dir', 'ROOT_CHANGED'), rootCanon)) verdict = 'ROOT_CHANGED';
        } catch (e) {
          verdict = e instanceof ProcessHostError ? e.code : 'EXECUTABLE_UNSTABLE';
        }
      }
      if (verdict !== undefined) {
        release(); // nothing was spawned and the id was not spent
        throw new ProcessHostError(verdict);
      }
      let admitted=true;
      try{if(config.beforeLaunch)admitted=config.beforeLaunch()===true;}catch{admitted=false;}
      if(!admitted){release();throw new ProcessHostError('LAUNCH_AUTHORIZATION_REFUSED');}
      used.add(runId); // no automatic retry: an id is spent once a launch is attempted
      return launch();
    })();
  }

  async function cancel(runId: string): Promise<boolean> {
    let id: string;
    try { id = validateRunId(runId); } catch { return false; }
    const a = active;
    if (!a || a.runId !== id) return false; // wrong, unknown or terminal ids can never kill anything
    if (!a.requestKill('CANCELLED')) return false;
    await a.done;
    return true;
  }

  function close(): Promise<void> {
    if (closePromise) return closePromise;
    closed = true;
    closePromise = (async () => {
      const a = active;
      if (a) {
        a.requestKill('CANCELLED');
        await a.done;
      }
    })();
    return closePromise;
  }

  return { run, cancel, close };
}
