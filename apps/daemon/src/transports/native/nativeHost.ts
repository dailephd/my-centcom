import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { join } from 'node:path';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  BootstrapSessionResponseV1Schema, NATIVE_MAX_INBOUND_BYTES, NATIVE_MAX_OUTBOUND_BYTES, NativeRequestV1Schema, NativeResponseV1Schema, SCHEMA_VERSION_V1,
  type NativeHostErrorCode, type NativeResponseV1,
} from '@my-centcom/contracts';
import { HOST_VERSION, HostConfigV1Schema, daemonTreeDigest, macMatches, sha256File, type HostConfigV1 } from '../../bootstrap/installLayout.js';
import { windowsDpapi, type Dpapi } from '../../storage/protectedSecrets.js';
import { DiagnosticLog, DIAG_LOG_DIR_NAME } from '../../storage/diagnosticLog.js';

/**
 * C02 NATIVE MESSAGING BOOTSTRAP HOST (SW-062). Chrome starts this (hidden) for ONE message from the pinned extension and stops it after the reply.
 *
 * It is deliberately NOT a shell, proxy, file reader or agent executor. It understands exactly two requests:
 *   PING    -> is an installation present for this extension?
 *   CONNECT -> find the installed daemon (or start it from the pinned, digest-verified files) and obtain a short-lived session bearer for the
 *              installation's principal, which it hands back to the extension. Bulk traffic stays on the authenticated loopback HTTP data plane.
 * Nothing in a message selects a program, path, argument, port or environment: all of that comes from the pinned host configuration, whose fields are
 * covered by an HMAC keyed with the DPAPI-protected installation secret. The calling origin is the one CHROME passes on the command line, compared with
 * the single pinned extension origin. Messages are length-bounded and schema-validated; secrets are never logged.
 */

const PID_RE = /^\d{1,10}$/;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface HostIo {
  readMessage(): Promise<Buffer | 'TOO_LARGE' | 'EOF'>;
  writeMessage(obj: unknown): Promise<void>;
}

/** Chrome framing: 4-byte little-endian length, then UTF-8 JSON. The body is rejected before it is buffered if the announced length is too large. */
export function stdioHostIo(input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): HostIo {
  let buf = Buffer.alloc(0);
  let ended = false;
  const waiters: Array<() => void> = [];
  input.on('data', (d: Buffer) => { buf = Buffer.concat([buf, d]); while (waiters.length) waiters.shift()?.(); if (buf.length > NATIVE_MAX_INBOUND_BYTES + 4) input.pause(); });
  input.on('end', () => { ended = true; while (waiters.length) waiters.shift()?.(); });
  input.on('error', () => { ended = true; while (waiters.length) waiters.shift()?.(); });
  const need = async (n: number): Promise<boolean> => { while (buf.length < n && !ended) await new Promise<void>((r) => waiters.push(r)); return buf.length >= n; };
  return {
    async readMessage() {
      if (!(await need(4))) return 'EOF';
      const len = buf.readUInt32LE(0);
      if (len === 0 || len > NATIVE_MAX_INBOUND_BYTES) return 'TOO_LARGE';
      if (!(await need(4 + len))) return 'EOF';
      const body = buf.subarray(4, 4 + len);
      buf = buf.subarray(4 + len);
      return body;
    },
    async writeMessage(obj) {
      const body = Buffer.from(JSON.stringify(obj), 'utf8');
      if (body.length > NATIVE_MAX_OUTBOUND_BYTES) throw new Error('OUTBOUND_TOO_LARGE');
      const head = Buffer.alloc(4); head.writeUInt32LE(body.length, 0);
      await new Promise<void>((resolve) => output.write(Buffer.concat([head, body]), () => resolve()));
    },
  };
}

class HostRefusal extends Error { constructor(public readonly code: NativeHostErrorCode) { super(code); } }

function pidAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === 'EPERM'; }
}

/** One loopback POST without any Origin or browser metadata. Bounded size and time. */
function postJson(port: number, path: string, body: unknown, timeoutMs = 4000): Promise<{ status: number; json: unknown } | 'UNREACHABLE' | 'NOT_A_DAEMON'> {
  return new Promise((resolve) => {
    const data = Buffer.from(JSON.stringify(body), 'utf8');
    const req = request({ host: '127.0.0.1', port, path, method: 'POST', headers: { 'content-type': 'application/json', 'content-length': data.length }, timeout: timeoutMs }, (res) => {
      const chunks: Buffer[] = []; let n = 0;
      res.on('data', (c: Buffer) => { n += c.length; if (n > 16384) { req.destroy(); resolve('NOT_A_DAEMON'); } else chunks.push(c); });
      res.on('end', () => {
        if (!String(res.headers['content-type'] ?? '').startsWith('application/json')) return resolve('NOT_A_DAEMON');
        try { resolve({ status: res.statusCode ?? 0, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }); } catch { resolve('NOT_A_DAEMON'); }
      });
    });
    req.on('timeout', () => { req.destroy(); resolve('UNREACHABLE'); });
    req.on('error', () => resolve('UNREACHABLE'));
    req.end(data);
  });
}

export interface HostDeps {
  dpapi: Dpapi;
  /** Starts the daemon process (production: detached, hidden, no console). Returns the child pid. */
  spawnDaemon(cfg: HostConfigV1): number;
  now(): number;
  startTimeoutMs: number;
  log?: DiagnosticLog;
}

export const productionHostDeps = (log?: DiagnosticLog): HostDeps => ({
  dpapi: windowsDpapi,
  now: Date.now,
  startTimeoutMs: 30_000,
  ...(log ? { log } : {}),
  spawnDaemon(cfg) {
    const env: Record<string, string> = {
      SystemRoot: process.env.SystemRoot ?? 'C:\\Windows',
      MY_CENTCOM_PROJECT_ROOT: cfg.projectRoot,
      MY_CENTCOM_DATA_ROOT: cfg.dataRoot,
      MY_CENTCOM_PUBLISH_RUNTIME: '1',
      TEMP: join(cfg.projectRoot, '.switchyard-data', 'child-tmp'), TMP: join(cfg.projectRoot, '.switchyard-data', 'child-tmp'),
      ...(cfg.approvedProject ? { MY_CENTCOM_APPROVED_PROJECT_ROOT: cfg.approvedProject.root, MY_CENTCOM_APPROVED_PROJECT_ID: cfg.approvedProject.projectId } : {}),
      ...(cfg.devSmokeProfiles ? { MY_CENTCOM_DEV_SMOKE: '1' } : {}),
      ...(process.env.ProgramFiles ? { ProgramFiles: process.env.ProgramFiles } : {}), ...(process.env.ProgramW6432 ? { ProgramW6432: process.env.ProgramW6432 } : {}),
      ...(process.env.SystemDrive ? { SystemDrive: process.env.SystemDrive } : {}), ...(process.env.USERPROFILE ? { USERPROFILE: process.env.USERPROFILE } : {}),
      ...(process.env.LOCALAPPDATA ? { LOCALAPPDATA: process.env.LOCALAPPDATA } : {}), ...(process.env.APPDATA ? { APPDATA: process.env.APPDATA } : {}),
    };
    mkdirSync(env.TEMP, { recursive: true });
    // SW-063: a plain detached Node spawn (libuv bInheritHandles=TRUE) hands the daemon every inheritable handle of THIS process, which includes the
    // pipe ends Chrome gave the host. A daemon holding them keeps the browser's pipes open after the browser quits (measured: Playwright's close()
    // never resolved while the daemon lived). Start-Process goes through ShellExecute, which inherits NO handles, so the daemon is fully independent of
    // Chrome. The short-lived PowerShell only carries three pinned paths (via its private environment, removed before the daemon starts) and exits.
    for (const v of [cfg.nodeExe, cfg.daemonEntry, cfg.projectRoot]) if (/["'%\r\n`$;&|<>^]/.test(v)) throw new HostRefusal('DAEMON_START_FAILED');
    const ps = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const script = "$n=$env:MC_N;$e=$env:MC_E;$c=$env:MC_C;Remove-Item Env:MC_N,Env:MC_E,Env:MC_C;" +
      "$p=Start-Process -FilePath $n -ArgumentList ('\"'+$e+'\"') -WorkingDirectory $c -WindowStyle Hidden -PassThru;[Console]::Out.Write($p.Id)";
    const r = spawnSync(ps, ['-NoProfile', '-NonInteractive', '-Command', script], {
      env: { ...env, MC_N: cfg.nodeExe, MC_E: cfg.daemonEntry, MC_C: cfg.projectRoot }, windowsHide: true, shell: false, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 20_000,
    });
    const pid = Number((r.stdout ?? '').trim());
    if (r.status !== 0 || !Number.isInteger(pid) || pid <= 0) throw new HostRefusal('DAEMON_START_FAILED');
    return pid;
  },
});

function readConfig(path: string): HostConfigV1 {
  let raw: unknown;
  try { raw = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw new HostRefusal((e as NodeJS.ErrnoException).code === 'ENOENT' ? 'HOST_NOT_INSTALLED' : 'HOST_CONFIG_INVALID'); }
  const p = HostConfigV1Schema.safeParse(raw);
  if (!p.success) throw new HostRefusal('HOST_CONFIG_INVALID');
  return p.data;
}

function readRuntime(dataRoot: string): { port: number; pid: number } | undefined {
  try {
    const r = JSON.parse(readFileSync(join(dataRoot, 'run', 'daemon.json'), 'utf8')) as { port?: unknown; pid?: unknown };
    if (typeof r.port === 'number' && Number.isInteger(r.port) && r.port > 0 && r.port < 65536 && typeof r.pid === 'number' && PID_RE.test(String(r.pid))) return { port: r.port, pid: r.pid };
  } catch { /* absent */ }
  return undefined;
}

async function trySession(cfg: HostConfigV1, secret: string, port: number): Promise<{ ok: true; bearer: string; expiresAt: string } | { ok: false; why: 'UNREACHABLE' | 'NOT_A_DAEMON' | 'REFUSED' }> {
  const r = await postJson(port, '/v1/bootstrap/session', { schemaVersion: SCHEMA_VERSION_V1, installationId: cfg.installationId, secret, extensionOrigin: cfg.extensionOrigin });
  if (r === 'UNREACHABLE' || r === 'NOT_A_DAEMON') return { ok: false, why: r };
  if (r.status === 403) return { ok: false, why: 'REFUSED' };
  if (r.status !== 200) return { ok: false, why: 'NOT_A_DAEMON' };
  const p = BootstrapSessionResponseV1Schema.safeParse(r.json);
  if (!p.success || p.data.installationId !== cfg.installationId) return { ok: false, why: 'NOT_A_DAEMON' };
  return { ok: true, bearer: p.data.bearerToken, expiresAt: p.data.expiresAt };
}

/** The whole CONNECT decision. Exported for process-level tests (the same code the real host runs). */
export async function connect(cfg: HostConfigV1, deps: HostDeps): Promise<NativeResponseV1> {
  let secret: string;
  try { secret = deps.dpapi.unprotect(Buffer.from(cfg.protectedSecretB64, 'base64')).toString('utf8'); } catch { throw new HostRefusal('HOST_CONFIG_INVALID'); }
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(secret) || !macMatches(secret, cfg)) throw new HostRefusal('HOST_CONFIG_TAMPERED');

  const respond = (port: number, s: { bearer: string; expiresAt: string }, started: boolean): NativeResponseV1 =>
    NativeResponseV1Schema.parse({ v: 1, ok: true, type: 'CONNECTED', port, bearerToken: s.bearer, expiresAt: s.expiresAt, installationId: cfg.installationId, daemonStarted: started });

  const rt = readRuntime(cfg.dataRoot);
  if (rt && pidAlive(rt.pid)) {
    const s = await trySession(cfg, secret, rt.port);
    if (s.ok) return respond(rt.port, s, false);
    if (s.why === 'REFUSED') throw new HostRefusal('SESSION_REFUSED');
    // the record points at something that is not our daemon (stale port reused, hung process): fall through to a fresh, verified start
    deps.log?.warn('DAEMON', 'host.connect', 'RUNTIME_RECORD_STALE', { outcome: 'REFUSED', meta: { why: s.why } });
  }

  // Pinned-file verification BEFORE anything is started.
  try { if (sha256File(cfg.nodeExe) !== cfg.nodeSha256) throw new HostRefusal('INSTALL_INTEGRITY_FAILED'); } catch (e) { throw e instanceof HostRefusal ? e : new HostRefusal('INSTALL_INTEGRITY_FAILED'); }
  if (!existsSync(cfg.daemonEntry) || daemonTreeDigest(cfg.projectRoot) !== cfg.daemonTreeSha256) throw new HostRefusal('UPDATE_REQUIRES_RECONSENT');

  // One starter at a time: a second host racing us waits for the first start instead of launching another daemon.
  const runDir = join(cfg.dataRoot, 'run');
  mkdirSync(runDir, { recursive: true });
  const startLock = join(runDir, 'start.lock');
  let iStart = false;
  try { writeFileSync(startLock, String(process.pid), { flag: 'wx' }); iStart = true; } catch {
    // SW-063: a host killed right after taking the lock must not block the next connect for the whole timeout. The lock records its owner's pid, so a
    // dead owner releases it at once. (If two hosts race this takeover the daemon's own single-instance lock still admits exactly one daemon.)
    const ownerDead = (): boolean => { try { const h = Number(readFileSync(startLock, 'utf8').trim()); return Number.isInteger(h) && h > 0 && !pidAlive(h); } catch { return false; } };
    try { if (ownerDead() || deps.now() - statSync(startLock).mtimeMs > deps.startTimeoutMs) { rmSync(startLock, { force: true }); writeFileSync(startLock, String(process.pid), { flag: 'wx' }); iStart = true; } } catch { /* another host owns the start */ }
  }
  try {
    let childPid: number | undefined;
    if (iStart) {
      childPid = deps.spawnDaemon(cfg);
      deps.log?.info('DAEMON', 'host.connect', 'DAEMON_START_REQUESTED', { outcome: 'STARTED', meta: { pid: childPid } });
    }
    const deadline = deps.now() + deps.startTimeoutMs;
    while (deps.now() < deadline) {
      const r = readRuntime(cfg.dataRoot);
      if (r && (childPid === undefined || r.pid === childPid) && pidAlive(r.pid)) {
        const s = await trySession(cfg, secret, r.port);
        if (s.ok) return respond(r.port, s, iStart);
        if (s.why === 'REFUSED') throw new HostRefusal('SESSION_REFUSED');
      }
      if (childPid !== undefined && !pidAlive(childPid)) throw new HostRefusal('DAEMON_START_FAILED');
      await sleep(150);
    }
    throw new HostRefusal(iStart ? 'DAEMON_START_FAILED' : 'DAEMON_NOT_RESPONDING');
  } finally {
    if (iStart) rmSync(startLock, { force: true });
  }
}

/** Handles exactly one message. `callerOrigin` is the origin argument Chrome passed (with its trailing slash). */
export async function handleOne(io: HostIo, configPath: string | undefined, callerOrigin: string | undefined, deps: HostDeps): Promise<NativeResponseV1> {
  const refuse = (code: NativeHostErrorCode): NativeResponseV1 => ({ v: 1, ok: false, code });
  const raw = await io.readMessage();
  if (raw === 'EOF') return refuse('HOST_MESSAGE_INVALID');
  if (raw === 'TOO_LARGE') return refuse('HOST_MESSAGE_TOO_LARGE');
  let msg: unknown;
  try { msg = JSON.parse(raw.toString('utf8')); } catch { return refuse('HOST_MESSAGE_INVALID'); }
  const m = NativeRequestV1Schema.safeParse(msg);
  if (!m.success) return refuse('HOST_MESSAGE_INVALID');
  try {
    if (!configPath) throw new HostRefusal('HOST_NOT_INSTALLED');
    const cfg = readConfig(configPath);
    const origin = typeof callerOrigin === 'string' ? callerOrigin.replace(/\/$/, '') : '';
    if (origin !== cfg.extensionOrigin) throw new HostRefusal('HOST_ORIGIN_MISMATCH');
    if (m.data.type === 'PING') return { v: 1, ok: true, type: 'PONG', installed: true, hostVersion: HOST_VERSION };
    return await connect(cfg, deps);
  } catch (e) {
    const code = e instanceof HostRefusal ? e.code : 'HOST_INTERNAL_ERROR';
    deps.log?.warn('DAEMON', 'host.handle', code, { outcome: 'REFUSED' });
    return refuse(code);
  }
}

function argValue(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(name);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1] : undefined;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const configPath = argValue(argv, '--config');
  const callerOrigin = argv.find((a) => /^chrome-extension:\/\/[a-p]{32}\/?$/.test(a));
  let log: DiagnosticLog | undefined;
  try {
    if (configPath) { const cfg = HostConfigV1Schema.safeParse(JSON.parse(readFileSync(configPath, 'utf8'))); if (cfg.success) log = new DiagnosticLog({ dir: join(cfg.data.dataRoot, DIAG_LOG_DIR_NAME), fileName: 'native-host.log' }); }
  } catch { /* logging is optional; the reply still follows */ }
  const io = stdioHostIo();
  const reply = await handleOne(io, configPath, callerOrigin, productionHostDeps(log));
  log?.info('DAEMON', 'host.reply', reply.ok ? (reply as { type: string }).type : (reply as { code: string }).code, { outcome: reply.ok ? 'OK' : 'REFUSED' });
  await io.writeMessage(reply);
  process.exit(0);
}

const isDirect = (() => { try { return realpathSync(fileURLToPath(import.meta.url)).toLowerCase() === realpathSync(process.argv[1] ?? '').toLowerCase(); } catch { return false; } })();
if (isDirect) {
  main().catch(() => {
    // last resort: a fixed refusal, never a stack trace or a path on the wire
    try { const b = Buffer.from(JSON.stringify({ v: 1, ok: false, code: 'HOST_INTERNAL_ERROR' })); const h = Buffer.alloc(4); h.writeUInt32LE(b.length, 0); process.stdout.write(Buffer.concat([h, b]), () => process.exit(0)); } catch { process.exit(0); }
  });
}
