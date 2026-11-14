import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { lstatSync, realpathSync, statSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { dirname, isAbsolute, normalize } from 'node:path';
import { PassThrough } from 'node:stream';

/**
 * C06 Windows Job-supervised launch adapter (SW-046, B03-F). It is an IMPLEMENTATION of process supervision for the
 * single existing boundedProcessHost; it is not a second public runner and nothing but trusted in-process
 * construction can select it (no request field, environment variable or daemon wiring).
 *
 * One helper process (supervisorMain.cs, built from tracked text into an ignored directory) is started per launch. It
 * owns one unnamed Job Object (KILL_ON_JOB_CLOSE, no breakaway), creates the pinned target SUSPENDED, assigns it to the
 * Job BEFORE it can execute, and relays bounded stdout/stderr frames. The versioned frame protocol is validated
 * strictly here: unknown types or fields, bad lengths, bad UTF-8, frames out of order, duplicate terminal frames and
 * truncation all produce a truthful FAILED supervision record, never a success. Nothing the helper reports is used as
 * an OS handle, a filename or an authorization fact.
 *
 * What this does NOT establish (reported as NOT_VERIFIED in every result): atomic image identity (this adapter reaches
 * the helper by PATH, so a residual race remains between the helper digest check and the helper's start), operating
 * system filesystem confinement, and private-database isolation. A Job Object restricts none of those.
 * Execution identity (SW-050): the trusted owner may construct the supervisor with the fixed identity RESTRICTED_LOW_INTEGRITY. The
 * helper then creates the target with a restricted PRIMARY token derived from the caller's own token (privileges removed, fixed
 * restricting-SID set, Low integrity), verifies that token and the child's actual token before the child can run, and reports it in
 * an 'I' frame that this decoder requires before 'S'. There is no fallback to the caller token and no request field can select an
 * identity. The identity is NOT general filesystem isolation (broad-ACL-independent Low-integrity writable locations, world-readable
 * files, same-user IPC and the network stay exposed) and the security tier is never claimed as enforced.
 */

export type StdinStatus = 'NOT_REQUESTED' | 'NOT_ATTEMPTED' | 'DELIVERED_EOF' | 'EARLY_EXIT' | 'ERROR';

export type SupervisorErrorCode =
  | 'UNSUPPORTED_PLATFORM'
  | 'HELPER_CONFIG_INVALID'
  | 'HELPER_UNVERIFIED';

/** Sanitized: only a fixed code. */
export class SupervisorError extends Error {
  constructor(public readonly code: SupervisorErrorCode) {
    super(code);
    this.name = 'SupervisorError';
  }
}

/** The only identities. CALLER_TOKEN is the SW-046 behavior (the helper's own token). Selected ONLY at trusted construction. */
export type { ExecutionIdentity } from '@my-centcom/contracts';
import type { ExecutionIdentity } from '@my-centcom/contracts';

export const MAX_REQUEST_BYTES = 65536;
export const MAX_FRAME_BYTES = 65536;
export const MAX_CONTROL_FRAMES = 1024;
const PROTOCOL_VERSION = 1;
const SHA256_HEX = /^[0-9a-fA-F]{64}$/;
const FAILURE_CODE = /^[A-Z][A-Z0-9_]{2,47}$/;

/** Observed dimensions, kept separate on purpose. A successful exit or an API return never implies tree termination. */
export type SupervisionEvidence = Readonly<{
  processLaunched: boolean;
  rootExited: boolean;
  /** True only when the helper confirmed IsProcessInJob and a resume previous-suspend-count of exactly 1. */
  jobAssignedBeforeResume: boolean;
  /** True only when every tracked Job member (PID + creation time) was observed gone and the Job's active count was 0. */
  knownTreeTerminatedAndChecked: boolean;
  executableDigestPrechecked: boolean;
  trackedJobMembersAtTermination: number | null;
  totalProcessesEverInJob: number | null;
  terminationWaitMs: number | null;
  terminationReason: string | null;
  cancelRequestedWhileRunning: boolean;
  ownerLossObserved: boolean;
  helperFailureCode: string | null;
  protocol: 'OK' | 'VIOLATION' | 'TRUNCATED' | 'NO_TERMINAL_FRAME';
  /**
   * SW-052 stdin delivery. NOT_REQUESTED: no stdin was asked for. NOT_ATTEMPTED: asked for, but the target never ran (or the report never came).
   * DELIVERED_EOF: every byte was accepted by the private pipe and the write end was closed (EOF); this is NOT proof the target consumed it
   * (it does prove the target read all but the pipe's small buffer). EARLY_EXIT: the target stopped reading first; bytesWritten < expected.
   */
  stdinStatus: StdinStatus;
  stdinBytesExpected: number | null;
  stdinBytesWritten: number | null;
  stdinEofClosed: boolean;
  /** The identity the trusted owner asked for. */
  executionIdentity: ExecutionIdentity;
  /** True only when the helper verified the created token AND the child's own primary token (restricted mode); always false for CALLER_TOKEN. */
  childTokenVerified: boolean;
  /** Actual primary-token observation, independent of the requested mode. */
  observedExecutionIdentity?: ExecutionIdentity | null;
  callerTokenVerified?: boolean;
  atomicImageIdentity: 'NOT_VERIFIED';
  osFilesystemConfinement: 'NOT_VERIFIED';
  privateDatabaseIsolation: 'NOT_VERIFIED';
}>;

export interface SupervisedLaunchSpec {
  exe: string;
  sha256: string;
  cwd: string;
  args: readonly string[];
  /** Already validated, allowlisted environment (non-empty strings). */
  env: Readonly<Record<string, string>>;
  /** SW-052: already validated approved UTF-8 input bytes (1..STDIN_MAX), delivered once on a private pipe. Absent = stdin ignored. */
  stdin?: Uint8Array;
}

/** The subset of ChildProcess that boundedProcessHost uses, plus the evidence accessor. */
export interface SupervisedChild extends EventEmitter {
  stdout: PassThrough;
  stderr: PassThrough;
  kill(signal?: NodeJS.Signals): boolean;
  evidence(): SupervisionEvidence;
  /** The helper process id (not the target's). Diagnostic only. */
  readonly helperPid: number | undefined;
}

export interface WindowsJobSupervisor {
  readonly kind: 'WINDOWS_JOB_SUPERVISOR';
  readonly executionIdentity: ExecutionIdentity;
  /** Re-hashes the helper executable; rejects with SupervisorError unless it equals the trusted digest. */
  verifyHelper(): Promise<void>;
  /** SW-052: throws SupervisorError('HELPER_CONFIG_INVALID') if this exact launch (including the identity and stdin this supervisor adds) cannot be encoded. Starts nothing. */
  checkLaunchRequest(spec: SupervisedLaunchSpec): void;
  spawn(spec: SupervisedLaunchSpec): SupervisedChild;
}

const BRANDED = new WeakSet<object>();
export const isWindowsJobSupervisor = (v: unknown): v is WindowsJobSupervisor => typeof v === 'object' && v !== null && BRANDED.has(v);

// ---------- frame encoding ----------
export function encodeFrame(type: string, payload: Buffer): Buffer {
  const h = Buffer.alloc(8);
  h[0] = 0x4d; h[1] = 0x43; h[2] = PROTOCOL_VERSION; h[3] = type.charCodeAt(0);
  h.writeUInt32LE(payload.length, 4);
  return Buffer.concat([h, payload]);
}
function rawField(tag: number, b: Uint8Array): Buffer {
  const h = Buffer.alloc(5);
  h[0] = tag; h.writeUInt32LE(b.length, 1);
  return Buffer.concat([h, b]);
}
function field(tag: number, text: string): Buffer {
  return rawField(tag, Buffer.from(text, 'utf8'));
}
/** Hard ceiling mirrored from the helper and the shared contract (STDIN_MAX_BYTES_V1). */
export const STDIN_MAX_BYTES = 32768;
export function encodeLaunchRequest(spec: SupervisedLaunchSpec, identity: ExecutionIdentity = 'CALLER_TOKEN'): Buffer {
  const parts: Buffer[] = [field(1, spec.exe), field(2, spec.sha256.toLowerCase()), field(3, spec.cwd)];
  for (const a of spec.args) parts.push(field(4, a));
  for (const [k, v] of Object.entries(spec.env)) parts.push(field(5, `${k}=${v}`));
  if (identity === 'RESTRICTED_LOW_INTEGRITY') parts.push(field(6, identity));
  if (spec.stdin !== undefined) {
    if (spec.stdin.length < 1 || spec.stdin.length > STDIN_MAX_BYTES) throw new SupervisorError('HELPER_CONFIG_INVALID');
    parts.push(rawField(7, spec.stdin), field(8, createHash('sha256').update(spec.stdin).digest('hex')));
  }
  const payload = Buffer.concat(parts);
  if (payload.length > MAX_REQUEST_BYTES) throw new SupervisorError('HELPER_CONFIG_INVALID');
  return encodeFrame('L', payload);
}

// ---------- strict text-frame schemas ----------
const SCHEMAS: Readonly<Record<string, readonly string[]>> = {
  H: ['digestPrecheck', 'shareMode'],
  N: ['status', 'bytesExpected', 'bytesWritten', 'win32', 'eofClosed'],
  I: ['identity', 'tokenType', 'restrictingSids', 'integrity', 'privileges', 'childTokenVerified'],
  J: ['identity', 'tokenType', 'callerTokenVerified'],
  S: ['pid', 'createTime', 'assignedBeforeResume', 'inJobConfirmed', 'resumePrevCount', 'activeBeforeResume', 'imageVerified', 'digestPrecheck'],
  X: ['exitCode', 'cancelled', 'ownerGone', 'protocolViolation', 'readersJoined'],
  T: ['total', 'snapshot', 'allGone', 'activeAfter', 'waitMs', 'reason'],
  F: ['code', 'win32'],
  Z: ['ok'],
};
const VALUE = /^[A-Za-z0-9_-]{1,40}$/;

class Violation extends Error {}

function parseKv(type: string, payload: Buffer): Map<string, string> {
  const keys = SCHEMAS[type];
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(payload); } catch { throw new Violation('utf8'); }
  const out = new Map<string, string>();
  const lines = text.split('\n');
  if (lines.pop() !== '') throw new Violation('lines');
  for (const line of lines) {
    const eq = line.indexOf('=');
    if (eq < 1) throw new Violation('kv');
    const k = line.slice(0, eq); const v = line.slice(eq + 1);
    if (!keys.includes(k) || out.has(k) || !VALUE.test(v)) throw new Violation('field');
    out.set(k, v);
  }
  if (out.size !== keys.length) throw new Violation('missing');
  return out;
}
const num = (m: Map<string, string>, k: string): number => {
  const v = m.get(k) ?? '';
  if (!/^[0-9]{1,15}$/.test(v)) throw new Violation('num');
  return Number(v);
};
const flag = (m: Map<string, string>, k: string): boolean => {
  const v = m.get(k);
  if (v !== '0' && v !== '1') throw new Violation('flag');
  return v === '1';
};

export interface DecoderSink {
  data(kind: 'O' | 'E', payload: Buffer): boolean;
  started(): void;
  /** The single valid terminal frame arrived. `launched` is false when it followed a launch failure. */
  terminal(launched: boolean): void;
  /** A violation was detected; the owner must stop trusting the stream and close the helper. */
  violation(kind: 'VIOLATION' | 'TRUNCATED'): void;
}

/**
 * Pure, I/O-free decoder for the helper's output stream. Everything the helper says is untrusted until it passes this
 * state machine: header magic/version, length <= MAX_FRAME_BYTES, known frame type, strict UTF-8 key=value schemas with
 * exactly the allowed keys, frame order, at most MAX_CONTROL_FRAMES control frames and exactly one terminal frame.
 */
export class HelperProtocolDecoder {
  readonly ev = {
    processLaunched: false, rootExited: false, jobAssignedBeforeResume: false, knownTreeTerminatedAndChecked: false,
    executableDigestPrechecked: false, trackedJobMembersAtTermination: null as number | null, totalProcessesEverInJob: null as number | null,
    terminationWaitMs: null as number | null, terminationReason: null as string | null, cancelRequestedWhileRunning: false,
    ownerLossObserved: false, helperFailureCode: null as string | null, protocol: 'OK' as SupervisionEvidence['protocol'],
    executionIdentity: 'CALLER_TOKEN' as ExecutionIdentity, childTokenVerified: false,
    observedExecutionIdentity: null as ExecutionIdentity | null, callerTokenVerified: false,
    stdinStatus: 'NOT_REQUESTED' as StdinStatus, stdinBytesExpected: null as number | null, stdinBytesWritten: null as number | null, stdinEofClosed: false,
  };
  sawN = false; sawI = false; sawS = false; sawX = false; sawT = false; sawZ = false; sawF = false; sawH = false;
  exitCode: number | null = null; cancelled = false;
  private controlFrames = 0;
  private pending: Buffer = Buffer.alloc(0);

  constructor(private readonly sink: DecoderSink, private readonly expectedIdentity: ExecutionIdentity = 'CALLER_TOKEN', private readonly expectedStdinBytes: number | null = null) {
    this.ev.executionIdentity = expectedIdentity;
    if (expectedStdinBytes !== null) { this.ev.stdinStatus = 'NOT_ATTEMPTED'; this.ev.stdinBytesExpected = expectedStdinBytes; }
  }

  get pendingBytes(): number { return this.pending.length; }

  feed(chunk: Buffer): void {
    if (this.ev.protocol !== 'OK') return;
    this.pending = this.pending.length === 0 ? chunk : Buffer.concat([this.pending, chunk]);
    try {
      for (;;) {
        if (this.pending.length < 8) break;
        if (this.pending[0] !== 0x4d || this.pending[1] !== 0x43 || this.pending[2] !== PROTOCOL_VERSION) throw new Violation('header');
        const len = this.pending.readUInt32LE(4);
        if (len > MAX_FRAME_BYTES) throw new Violation('length');
        if (this.pending.length < 8 + len) break;
        const type = String.fromCharCode(this.pending[3]);
        const payload = Buffer.from(this.pending.subarray(8, 8 + len));
        this.pending = this.pending.subarray(8 + len);
        this.frame(type, payload);
      }
    } catch (e) {
      if (!(e instanceof Violation)) throw e;
      this.ev.protocol = 'VIOLATION';
      this.ev.knownTreeTerminatedAndChecked = false; // a stream that broke its own contract is not trusted for any positive claim
      this.ev.childTokenVerified = false;
      this.ev.callerTokenVerified = false;
      this.ev.observedExecutionIdentity = null;
      this.sink.violation('VIOLATION');
    }
  }

  /** The helper's stdout ended. Truthfully classify a stream that stopped without a terminal frame. */
  endOfStream(): void {
    if (this.sawZ || this.ev.protocol !== 'OK') return;
    this.ev.protocol = this.pending.length > 0 ? 'TRUNCATED' : 'NO_TERMINAL_FRAME';
  }

  private frame(type: string, payload: Buffer): void {
    if (this.sawZ) throw new Violation('after-terminal');
    if (type !== 'O' && type !== 'E') {
      this.controlFrames += 1;
      if (this.controlFrames > MAX_CONTROL_FRAMES) throw new Violation('control-frames');
    }
    const ev = this.ev;
    switch (type) {
      case 'H': {
        if (this.sawH || this.sawS || this.sawF) throw new Violation('order');
        const m = parseKv('H', payload);
        if (!flag(m, 'digestPrecheck') || m.get('shareMode') !== 'read-only') throw new Violation('H');
        this.sawH = true; ev.executableDigestPrechecked = true; return;
      }
      case 'I': {
        // Identity report: only when the trusted owner asked for the restricted identity, once, after H and before S.
        if (this.expectedIdentity !== 'RESTRICTED_LOW_INTEGRITY' || !this.sawH || this.sawI || this.sawS || this.sawF) throw new Violation('order');
        const m = parseKv('I', payload);
        if (m.get('identity') !== 'RESTRICTED_LOW_INTEGRITY' || m.get('tokenType') !== 'primary' || m.get('integrity') !== 'low' || m.get('restrictingSids') !== '5' || m.get('privileges') !== '1' || !flag(m, 'childTokenVerified')) throw new Violation('I');
        this.sawI = true; ev.childTokenVerified = true; ev.observedExecutionIdentity = 'RESTRICTED_LOW_INTEGRITY'; return;
      }
      case 'J': {
        if (this.expectedIdentity !== 'CALLER_TOKEN' || !this.sawH || this.sawI || this.sawS || this.sawF) throw new Violation('order');
        const m = parseKv('J', payload);
        if (m.get('identity') !== 'CALLER_TOKEN' || m.get('tokenType') !== 'primary' || !flag(m, 'callerTokenVerified')) throw new Violation('J');
        this.sawI = true; ev.callerTokenVerified = true; ev.observedExecutionIdentity = 'CALLER_TOKEN'; return;
      }
      case 'S': {
        if (!this.sawH || this.sawS || this.sawF) throw new Violation('order');
        if (this.expectedIdentity === 'RESTRICTED_LOW_INTEGRITY' && !this.sawI) throw new Violation('identity-not-verified');
        const m = parseKv('S', payload);
        num(m, 'pid'); if (!/^[0-9]{1,20}$/.test(m.get('createTime') ?? '')) throw new Violation('num'); num(m, 'activeBeforeResume');
        if (!flag(m, 'assignedBeforeResume') || !flag(m, 'inJobConfirmed') || !flag(m, 'imageVerified') || !flag(m, 'digestPrecheck') || num(m, 'resumePrevCount') !== 1) throw new Violation('S');
        this.sawS = true; ev.processLaunched = true; ev.jobAssignedBeforeResume = true;
        this.sink.started();
        return;
      }
      case 'O': case 'E': {
        if (!this.sawS || this.sawX) throw new Violation('order');
        if (payload.length === 0 || payload.length > 16384) throw new Violation('chunk');
        this.sink.data(type, payload);
        return;
      }
      case 'N': {
        // Stdin report: only when the trusted owner asked for stdin delivery, once, after S and before X.
        if (this.expectedStdinBytes === null || !this.sawS || this.sawX || this.sawN) throw new Violation('order');
        const m = parseKv('N', payload);
        const status = m.get('status');
        const expected = num(m, 'bytesExpected'); const written = num(m, 'bytesWritten'); num(m, 'win32'); const eof = flag(m, 'eofClosed');
        if (expected !== this.expectedStdinBytes || written > expected) throw new Violation('N');
        if (status === 'delivered') { if (written !== expected || !eof) throw new Violation('N'); }
        else if (status === 'early_exit' || status === 'error') { if (eof) throw new Violation('N'); }
        else throw new Violation('N');
        this.sawN = true;
        ev.stdinStatus = status === 'delivered' ? 'DELIVERED_EOF' : status === 'early_exit' ? 'EARLY_EXIT' : 'ERROR';
        ev.stdinBytesWritten = written; ev.stdinEofClosed = eof;
        return;
      }
      case 'X': {
        if (!this.sawS || this.sawX) throw new Violation('order');
        if (this.expectedStdinBytes !== null && !this.sawN) throw new Violation('stdin-not-reported');
        const m = parseKv('X', payload);
        this.exitCode = num(m, 'exitCode') | 0;
        this.cancelled = flag(m, 'cancelled');
        ev.cancelRequestedWhileRunning = this.cancelled;
        ev.ownerLossObserved = flag(m, 'ownerGone');
        const proto = flag(m, 'protocolViolation'); flag(m, 'readersJoined');
        this.sawX = true; ev.rootExited = true;
        if (proto) throw new Violation('helper-saw-bad-control-frame');
        return;
      }
      case 'T': {
        if (!this.sawX || this.sawT) throw new Violation('order');
        const m = parseKv('T', payload);
        const allGone = flag(m, 'allGone');
        ev.totalProcessesEverInJob = num(m, 'total'); ev.trackedJobMembersAtTermination = num(m, 'snapshot'); ev.terminationWaitMs = num(m, 'waitMs');
        const activeAfter = num(m, 'activeAfter'); ev.terminationReason = m.get('reason') ?? null;
        this.sawT = true;
        ev.knownTreeTerminatedAndChecked = allGone && activeAfter === 0 && this.sawS && ev.jobAssignedBeforeResume;
        return;
      }
      case 'F': {
        if (this.sawF) throw new Violation('order');
        const m = parseKv('F', payload);
        const code = m.get('code') ?? '';
        if (!FAILURE_CODE.test(code)) throw new Violation('F');
        num(m, 'win32');
        this.sawF = true; ev.helperFailureCode = code; return;
      }
      case 'Z': {
        const m = parseKv('Z', payload);
        const ok = flag(m, 'ok');
        if (ok ? !(this.sawS && this.sawX && this.sawT && !this.sawF && (this.expectedStdinBytes === null || this.sawN)) : !this.sawF) throw new Violation('Z');
        this.sawZ = true;
        this.sink.terminal(this.sawS);
        return;
      }
      default: throw new Violation('type');
    }
  }
}

export function createWindowsJobSupervisor(config: { helperPath: string; helperSha256: string; executionIdentity?: ExecutionIdentity }): WindowsJobSupervisor {
  if (process.platform !== 'win32') throw new SupervisorError('UNSUPPORTED_PLATFORM');
  if (config === null || typeof config !== 'object') throw new SupervisorError('HELPER_CONFIG_INVALID');
  const { helperPath, helperSha256 } = config;
  const identity: ExecutionIdentity = config.executionIdentity === undefined ? 'CALLER_TOKEN' : config.executionIdentity;
  if (identity !== 'CALLER_TOKEN' && identity !== 'RESTRICTED_LOW_INTEGRITY') throw new SupervisorError('HELPER_CONFIG_INVALID');
  if (Object.keys(config).some((k) => k !== 'helperPath' && k !== 'helperSha256' && k !== 'executionIdentity')) throw new SupervisorError('HELPER_CONFIG_INVALID');
  if (typeof helperPath !== 'string' || helperPath.length === 0 || helperPath.length > 1024 || !isAbsolute(helperPath) || !/^[A-Za-z]:[\\/]/.test(helperPath) || /[\u0000-\u001f]/.test(helperPath)) throw new SupervisorError('HELPER_CONFIG_INVALID');
  if (typeof helperSha256 !== 'string' || !SHA256_HEX.test(helperSha256)) throw new SupervisorError('HELPER_CONFIG_INVALID');
  let canon: string;
  try {
    const st = lstatSync(helperPath);
    if (st.isSymbolicLink() || !st.isFile()) throw new SupervisorError('HELPER_CONFIG_INVALID');
    canon = realpathSync.native(helperPath);
    if (canon.toLowerCase() !== normalize(helperPath).toLowerCase()) throw new SupervisorError('HELPER_CONFIG_INVALID');
  } catch (e) {
    if (e instanceof SupervisorError) throw e;
    throw new SupervisorError('HELPER_CONFIG_INVALID');
  }
  const expected = Buffer.from(helperSha256, 'hex');
  const pinned = statSync(canon, { bigint: true });
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  if (typeof systemRoot !== 'string' || !isAbsolute(systemRoot)) throw new SupervisorError('HELPER_CONFIG_INVALID');

  async function verifyHelper(): Promise<void> {
    let fh: Awaited<ReturnType<typeof open>> | undefined;
    try {
      fh = await open(canon, 'r');
      const before = await fh.stat({ bigint: true });
      if (!before.isFile() || before.dev !== pinned.dev || before.ino !== pinned.ino || before.size !== pinned.size) throw new SupervisorError('HELPER_UNVERIFIED');
      const hash = createHash('sha256');
      const buf = Buffer.allocUnsafe(1 << 16);
      let total = 0n;
      for (;;) {
        const { bytesRead } = await fh.read(buf, 0, buf.length, null);
        if (bytesRead === 0) break;
        total += BigInt(bytesRead);
        if (total > before.size) throw new SupervisorError('HELPER_UNVERIFIED');
        hash.update(buf.subarray(0, bytesRead));
      }
      const after = await fh.stat({ bigint: true });
      if (total !== before.size || after.size !== before.size || after.mtimeNs !== before.mtimeNs) throw new SupervisorError('HELPER_UNVERIFIED');
      const d = hash.digest();
      if (d.length !== expected.length || !timingSafeEqual(d, expected)) throw new SupervisorError('HELPER_UNVERIFIED');
    } catch (e) {
      if (e instanceof SupervisorError) throw e;
      throw new SupervisorError('HELPER_UNVERIFIED');
    } finally {
      try { await fh?.close(); } catch { /* closed */ }
    }
  }

  function spawnSupervised(spec: SupervisedLaunchSpec): SupervisedChild {
    const launch = encodeLaunchRequest(spec, identity); // throws before any process exists if the request is oversize
    const em = new EventEmitter() as SupervisedChild;
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    (em as { stdout: PassThrough }).stdout = stdout;
    (em as { stderr: PassThrough }).stderr = stderr;

    let ended = false; let killedHelper = false; let cancelSent = false;
    const helper: ChildProcess = spawn(canon, [], {
      cwd: dirname(canon),
      env: { SystemRoot: systemRoot as string, WINDIR: systemRoot as string, TEMP: spec.env.TEMP ?? spec.env.temp ?? (systemRoot as string), TMP: spec.env.TMP ?? spec.env.tmp ?? (systemRoot as string) },
      shell: false, windowsHide: true, detached: false, stdio: ['pipe', 'pipe', 'ignore'],
    });
    const killHelper = (): void => { if (!killedHelper) { killedHelper = true; try { helper.kill(); } catch { /* gone */ } } };

    const finishStreams = (): void => {
      if (ended) return;
      ended = true;
      const signal = dec.cancelled ? 'SIGTERM' : null;
      const code = dec.cancelled ? null : dec.exitCode;
      setImmediate(() => {
        em.emit('exit', code, signal);
        stdout.end(); stderr.end();
        setImmediate(() => em.emit('close', code, signal));
      });
    };
    const failBeforeStart = (): void => {
      if (ended) return;
      ended = true;
      setImmediate(() => { em.emit('error', new Error('SUPERVISOR_LAUNCH_FAILED')); stdout.end(); stderr.end(); });
    };

    const dec = new HelperProtocolDecoder({
      data: (kind, payload) => {
        const s = kind === 'O' ? stdout : stderr;
        const ok = s.write(payload);
        if (!ok) { helper.stdout?.pause(); s.once('drain', () => helper.stdout?.resume()); }
        return ok;
      },
      started: () => { setImmediate(() => em.emit('spawn')); },
      terminal: (launched) => { if (launched) finishStreams(); else failBeforeStart(); },
      violation: () => killHelper(), // closing the helper closes the Job (KILL_ON_JOB_CLOSE)
    }, identity, spec.stdin === undefined ? null : spec.stdin.length);

    helper.stdout?.on('data', (c: Buffer) => dec.feed(c));
    helper.stdout?.on('error', () => undefined);
    helper.stdin?.on('error', () => undefined);
    helper.once('error', () => { dec.endOfStream(); failBeforeStart(); });
    helper.once('close', () => {
      dec.endOfStream();
      if (ended || dec.sawZ) return;
      // The helper ended without a valid terminal frame. If the target had started, nothing was positively checked.
      if (!dec.sawS) failBeforeStart(); else finishStreams();
    });

    try { helper.stdin?.write(launch); } catch { killHelper(); }

    (em as { kill: SupervisedChild['kill'] }).kill = (signal?: NodeJS.Signals): boolean => {
      if (ended || killedHelper) return false;
      if (signal === 'SIGKILL') { killHelper(); return true; }
      if (cancelSent) return true;
      cancelSent = true;
      try { helper.stdin?.write(encodeFrame('C', Buffer.alloc(0))); } catch { /* helper gone */ }
      return true;
    };
    (em as { evidence: SupervisedChild['evidence'] }).evidence = (): SupervisionEvidence => Object.freeze({
      ...dec.ev,
      atomicImageIdentity: 'NOT_VERIFIED' as const,
      osFilesystemConfinement: 'NOT_VERIFIED' as const,
      privateDatabaseIsolation: 'NOT_VERIFIED' as const,
    });
    Object.defineProperty(em, 'helperPid', { get: () => helper.pid });
    return em;
  }

  const supervisor: WindowsJobSupervisor = Object.freeze({
    kind: 'WINDOWS_JOB_SUPERVISOR' as const,
    executionIdentity: identity,
    verifyHelper,
    checkLaunchRequest: (spec: SupervisedLaunchSpec): void => { encodeLaunchRequest(spec, identity); },
    spawn: spawnSupervised,
  });
  BRANDED.add(supervisor);
  return supervisor;
}
