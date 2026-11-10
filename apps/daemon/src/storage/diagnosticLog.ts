import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { DIAG_LEVEL_RANK, formatDiagEvent, makeDiagEvent, type DiagEventV1, type DiagLevel } from '@my-centcom/contracts';

/**
 * SW-062: the daemon's single diagnostic log (C09 owns durable local state).
 *
 * - JSON Lines, one sanitised event per line (contracts `makeDiagEvent` is the only constructor: secrets, challenge/approval codes, prompts,
 *   conversation text, bearer tokens and filesystem paths cannot be recorded).
 * - Lives in `<private data root>/logs/`. That directory is created INSIDE the already verified private data root, so it inherits the
 *   protected current-user + SYSTEM DACL (POSIX: 0700 dir / 0600 file). The inheritance of the logs files themselves is NOT separately verified.
 * - Bounded: each file is capped (`maxBytes`), at most `maxFiles` files exist (daemon.log, daemon.log.1 ...), a single line is capped, and an
 *   in-memory ring of recent events serves the operator console. Oldest data is dropped, never grown.
 * - Never throws: a logging failure must not change the outcome of a request. Failures are only counted (`writeFailures`).
 */

export const DIAG_LOG_DIR_NAME = 'logs';
export const DIAG_LOG_FILE_NAME = 'daemon.log';
export const DIAG_LOG_DEFAULT_MAX_BYTES = 1_048_576;
export const DIAG_LOG_DEFAULT_MAX_FILES = 4;
export const DIAG_LOG_MAX_LINE_BYTES = 2048;
export const DIAG_RING_SIZE = 200;

export interface DiagnosticLogOptions {
  /** Directory that holds the log files, or undefined for memory-only (tests, or when no private data root exists). */
  readonly dir?: string;
  readonly maxBytes?: number;
  readonly maxFiles?: number;
  readonly minLevel?: DiagLevel;
  readonly ringSize?: number;
  readonly now?: () => number;
  /** SW-062: base file name (default daemon.log); the native host writes native-host.log in the same private logs directory. */
  readonly fileName?: string;
}

export type DiagFields = Partial<Pick<DiagEventV1, 'correlationId' | 'outcome' | 'elapsedMs'>> & { meta?: unknown };

export class DiagnosticLog {
  private readonly dir: string | undefined;
  private readonly maxBytes: number;
  private readonly maxFiles: number;
  private readonly minRank: number;
  private readonly ringSize: number;
  private readonly now: () => number;
  private readonly fileName: string;
  private readonly ring: DiagEventV1[] = [];
  private size = 0;
  writeFailures = 0;

  constructor(opts: DiagnosticLogOptions = {}) {
    this.dir = opts.dir;
    this.maxBytes = Math.max(1024, opts.maxBytes ?? DIAG_LOG_DEFAULT_MAX_BYTES);
    this.maxFiles = Math.max(1, Math.min(10, opts.maxFiles ?? DIAG_LOG_DEFAULT_MAX_FILES));
    this.minRank = DIAG_LEVEL_RANK[opts.minLevel ?? 'INFO'];
    this.ringSize = Math.max(10, opts.ringSize ?? DIAG_RING_SIZE);
    this.now = opts.now ?? Date.now;
    this.fileName = opts.fileName !== undefined && /^[a-z][a-z0-9-]{0,40}\.log$/.test(opts.fileName) ? opts.fileName : DIAG_LOG_FILE_NAME;
    if (this.dir !== undefined) {
      try {
        mkdirSync(this.dir, { recursive: true, mode: 0o700 });
        const f = this.file(0);
        this.size = existsSync(f) ? statSync(f).size : 0;
      } catch { this.writeFailures += 1; }
    }
  }

  get filePath(): string | undefined { return this.dir === undefined ? undefined : this.file(0); }
  private file(i: number): string { return join(this.dir as string, i === 0 ? this.fileName : `${this.fileName}.${i}`); }

  log(level: DiagLevel, component: DiagEventV1['component'], operation: string, event: string, f: DiagFields = {}): DiagEventV1 {
    const e = makeDiagEvent({ ts: new Date(this.now()).toISOString(), level, component, operation, event, ...f });
    if (DIAG_LEVEL_RANK[level] < this.minRank) return e;
    this.ring.push(e);
    if (this.ring.length > this.ringSize) this.ring.splice(0, this.ring.length - this.ringSize);
    this.append(e);
    return e;
  }
  debug(c: DiagEventV1['component'], op: string, ev: string, f?: DiagFields): DiagEventV1 { return this.log('DEBUG', c, op, ev, f); }
  info(c: DiagEventV1['component'], op: string, ev: string, f?: DiagFields): DiagEventV1 { return this.log('INFO', c, op, ev, f); }
  warn(c: DiagEventV1['component'], op: string, ev: string, f?: DiagFields): DiagEventV1 { return this.log('WARN', c, op, ev, f); }
  error(c: DiagEventV1['component'], op: string, ev: string, f?: DiagFields): DiagEventV1 { return this.log('ERROR', c, op, ev, f); }

  recent(n = 20, correlationId?: string): readonly DiagEventV1[] {
    const all = correlationId === undefined ? this.ring : this.ring.filter((e) => e.correlationId === correlationId);
    return all.slice(-Math.max(1, Math.min(n, this.ringSize)));
  }

  /** SW-097 allowlisted daemon lifecycle only, replayed from the existing rotated log.
   * No request, project, metadata, path or log body crosses this boundary. */
  lifecycleHistory(): {ts:string;event:string}[] {
    const out = new Map<string,{ts:string;event:string}>();
    const take = (v: {ts?:unknown;component?:unknown;event?:unknown}) => {
      if (v.component !== 'DAEMON' || typeof v.ts !== 'string' || !Number.isFinite(Date.parse(v.ts)) || !['DAEMON_STARTING','DAEMON_LISTENING','DAEMON_STOPPING','DAEMON_STOPPED'].includes(String(v.event))) return;
      out.set(`${v.ts}:${v.event}`,{ts:v.ts,event:String(v.event)});
    };
    if (this.dir) for (let i=this.maxFiles-1;i>=0;i--) {
      try {
        const file=this.file(i); if (statSync(file).size > this.maxBytes + DIAG_LOG_MAX_LINE_BYTES) continue;
        for (const line of readFileSync(file,'utf8').split('\n')) { try { take(JSON.parse(line) as {ts?:unknown;component?:unknown;event?:unknown}); } catch { /* incomplete last line is unavailable */ } }
      } catch { /* absent/rotated file: no invented event */ }
    }
    for (const e of this.ring) take(e);
    return [...out.values()].sort((a,b)=>a.ts.localeCompare(b.ts)).slice(-12);
  }

  private append(e: DiagEventV1): void {
    if (this.dir === undefined) return;
    let line = JSON.stringify(e);
    if (Buffer.byteLength(line, 'utf8') > DIAG_LOG_MAX_LINE_BYTES) {
      line = JSON.stringify({ ts: e.ts, level: e.level, component: e.component, operation: e.operation, event: e.event, ...(e.correlationId ? { correlationId: e.correlationId } : {}), meta: { _truncated: true } });
    }
    line += '\n';
    const bytes = Buffer.byteLength(line, 'utf8');
    try {
      if (this.size + bytes > this.maxBytes && this.size > 0) this.rotate();
      appendFileSync(this.file(0), line, { encoding: 'utf8', mode: 0o600 });
      this.size += bytes;
    } catch { this.writeFailures += 1; }
  }

  private rotate(): void {
    try { rmSync(this.file(this.maxFiles - 1), { force: true }); } catch { /* best effort */ }
    for (let i = this.maxFiles - 2; i >= 0; i -= 1) {
      try { if (existsSync(this.file(i))) renameSync(this.file(i), this.file(i + 1)); } catch { this.writeFailures += 1; }
    }
    this.size = 0;
  }
}

export const formatDiagLine = formatDiagEvent;
