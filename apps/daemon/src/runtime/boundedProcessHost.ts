import { spawn, type ChildProcess } from 'node:child_process';
import { lstatSync, realpathSync, statSync, existsSync } from 'node:fs';
import { join, isAbsolute, normalize, sep } from 'node:path';
import { RunIdSchema } from '@my-centcom/contracts';

/**
 * C06 bounded subprocess host (B03-A). A provider-neutral, process-local MECHANISM.
 *
 * What it does: validates one request, spawns exactly one pinned executable with an argv array (shell:false,
 * windowsHide:true, detached:false), a brand-new explicit environment, bounded stdout/stderr, a timeout and
 * cancellation, and reports a truthful outcome.
 *
 * What it is NOT: a sandbox. cwd, shell:false, windowsHide and the environment allowlist do NOT stop the child
 * from reading or writing anywhere the current user can. There is deliberately no "sandboxVerified" notion here.
 * Descendant processes are not tracked: processTreeTerminated is never reported true in this batch (see
 * ProcessHostResult). Output is untrusted data and is never logged by this module. This module has no durable
 * state, no HTTP, no authorization decision and no knowledge of any agent; its only legitimate future caller is a
 * trusted coordinator that already holds an independently verified executable and capability.
 */

export type ProcessHostLimits = Readonly<{
  timeoutMs: number;
  maxStdoutBytes: number;
  maxStderrBytes: number;
  maxArgvBytes: number;
  maxArguments: number;
}>;

export type ProcessHostRequest = Readonly<{
  runId: string;
  executablePath: string;
  args: readonly string[];
  cwd: string;
  environment: Readonly<Record<string, string>>;
}>;

/**
 * processTreeTerminated: this host observes only its direct child. It is `null` when no termination was needed or
 * when the direct child was reaped but descendants were not observed (the only truthful positive in B03-A), and
 * `false` when the direct child could not be confirmed terminated. It is never `true`.
 */
export type ProcessHostResult = Readonly<{
  runId: string;
  outcome: 'EXITED' | 'TIMEOUT' | 'CANCELLED' | 'SPAWN_FAILED' | 'OUTPUT_LIMIT_EXCEEDED';
  exitCode: number | null;
  signal: string | null;
  stdoutUtf8: string;
  stderrUtf8: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  processTreeTerminated: boolean | null;
  durationMs: number;
}>;

export type ProcessHostErrorCode =
  | 'CONFIG_INVALID'
  | 'LIMITS_INVALID'
  | 'REQUEST_INVALID'
  | 'RUN_ID_INVALID'
  | 'EXECUTABLE_MISMATCH'
  | 'CWD_NOT_APPROVED_ROOT'
  | 'ROOT_CHANGED'
  | 'ARGV_INVALID'
  | 'ENV_INVALID'
  | 'HOST_BUSY'
  | 'DUPLICATE_RUN_ID'
  | 'RUN_HISTORY_FULL'
  | 'HOST_CLOSED';

/** Sanitized: only a fixed code, never a path, argument, environment value or output. */
export class ProcessHostError extends Error {
  constructor(public readonly code: ProcessHostErrorCode) {
    super(code);
    this.name = 'ProcessHostError';
  }
}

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
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > defaults[key]) return fail('LIMITS_INVALID');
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

interface ActiveRun {
  runId: string;
  /** True only when this call set the termination cause (first cause wins). */
  requestKill: (why: 'CANCELLED') => boolean;
  done: Promise<void>;
}

export function createBoundedProcessHost(config: {
  approvedProjectRoot: string;
  approvedExecutablePath: string;
  limits?: Partial<ProcessHostLimits>;
}): {
  run(request: ProcessHostRequest): Promise<ProcessHostResult>;
  cancel(runId: string): Promise<boolean>;
  close(): Promise<void>;
} {
  if (config === null || typeof config !== 'object') fail('CONFIG_INVALID');
  const limits = resolveLimits(config.limits);
  const rootCanon = canonicalReal(config.approvedProjectRoot, 'dir', 'CONFIG_INVALID');
  if (!existsSync(join(rootCanon, '.git'))) fail('CONFIG_INVALID');
  const exeCanon = canonicalReal(config.approvedExecutablePath, 'file', 'CONFIG_INVALID');
  const exeIdentity = identityOf(exeCanon);
  const exeDir = trimSep(normalize(join(exeCanon, '..')));

  const used = new Set<string>();
  let active: ActiveRun | undefined;
  let closed = false;
  let closePromise: Promise<void> | undefined;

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
    if (request === null || typeof request !== 'object') return fail('REQUEST_INVALID');
    const runId = validateRunId(request.runId);
    if (used.has(runId)) return fail('DUPLICATE_RUN_ID');
    if (active) return fail('HOST_BUSY');
    if (used.size >= MAX_RUN_HISTORY) return fail('RUN_HISTORY_FULL');

    const exe = canonicalReal(request.executablePath, 'file', 'EXECUTABLE_MISMATCH');
    if (!sameFs(exe, exeCanon) || identityOf(exe) !== exeIdentity) return fail('EXECUTABLE_MISMATCH');
    if (!sameFs(canonicalReal(config.approvedProjectRoot, 'dir', 'ROOT_CHANGED'), rootCanon)) return fail('ROOT_CHANGED');
    const cwd = canonicalReal(request.cwd, 'dir', 'CWD_NOT_APPROVED_ROOT');
    if (!sameFs(cwd, rootCanon)) return fail('CWD_NOT_APPROVED_ROOT');
    const args = validateArgs(request.args, limits);
    const env = buildEnvironment(request.environment, exeDir);

    used.add(runId); // no automatic retry: an id is spent once a launch is attempted
    const startedAt = process.hrtime.bigint();
    const elapsedMs = (): number => Number((process.hrtime.bigint() - startedAt) / 1000000n);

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
    let child: ChildProcess | undefined;
    const timers = new Set<NodeJS.Timeout>();
    let resolveDone: () => void = () => undefined;
    const done = new Promise<void>((r) => { resolveDone = r; });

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
        if (spawnFailed) outcome = 'SPAWN_FAILED';
        else if (cause === undefined) outcome = 'EXITED';
        else if (cause !== 'OUTPUT_LIMIT_EXCEEDED' && exited && exitSignal === null && exitCode === 0) outcome = 'EXITED'; // completion won the race
        else outcome = cause;
        const result: ProcessHostResult = Object.freeze({
          runId,
          outcome,
          exitCode: spawnFailed ? null : exitCode,
          signal: spawnFailed ? null : exitSignal,
          stdoutUtf8: decodeBounded(out.chunks, out.truncated),
          stderrUtf8: decodeBounded(err.chunks, err.truncated),
          stdoutTruncated: out.truncated,
          stderrTruncated: err.truncated,
          processTreeTerminated: killIssued ? (exited ? null : false) : null,
          durationMs: elapsedMs(),
        });
        if (active?.runId === runId) active = undefined;
        resolve(result);
        resolveDone();
      };

      const issueKill = (why: 'TIMEOUT' | 'CANCELLED' | 'OUTPUT_LIMIT_EXCEEDED'): boolean => {
        if (cause !== undefined || exited || settled) return false;
        cause = why;
        killIssued = true;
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

      const collect = (s: typeof out, limit: number) => (chunk: Buffer): void => {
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

      active = {
        runId,
        requestKill: (why) => issueKill(why),
        done,
      };

      try {
        child = spawn(exe, args, {
          cwd,
          env,
          shell: false,
          windowsHide: true,
          detached: false,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch {
        spawnFailed = true;
        finish();
        return;
      }
      const c = child;
      c.once('spawn', () => { spawned = true; });
      c.once('error', () => {
        if (!spawned) { spawnFailed = true; finish(); }
      });
      c.stdout?.on('data', collect(out, limits.maxStdoutBytes));
      c.stderr?.on('data', collect(err, limits.maxStderrBytes));
      c.stdout?.on('error', () => undefined);
      c.stderr?.on('error', () => undefined);
      c.once('exit', (code, signal) => {
        exited = true;
        exitCode = code;
        exitSignal = signal;
        timers.add(setTimeout(() => finish(), PIPE_DRAIN_GRACE_MS)); // a descendant holding a pipe cannot hold the result
      });
      c.once('close', () => finish());
      timers.add(setTimeout(() => { issueKill('TIMEOUT'); }, limits.timeoutMs));
    });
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
