import { StringDecoder } from 'node:string_decoder';
import {
  EVIDENCE_LIMITS, newCorrelationId, ExecutionClassificationSchema,
  type EvidenceEventKind, type ExecutionClassification, type ExecutionEvidenceExport, type ExecutionFailureView,
} from '@my-centcom/contracts';
import { classifyExecution, type ClassifierInput } from '../runtime/executionDiagnostics.js';
import type { ProcessObserver } from '../runtime/boundedProcessHost.js';
import { promptLinesOf, redactText, summarizeStdoutLine } from '../runtime/evidenceRedaction.js';
import type { ExecutionEvidenceEventRow, SqliteLedger } from './sqliteLedger.js';

/**
 * C09 execution telemetry (SW-068): the single, generic, fail-closed evidence recorder for every external CLI execution.
 *
 *  - begin() writes the evidence header BEFORE any process exists; if the store cannot be written the operation is not launched (TelemetryUnavailableError).
 *  - Every later fact is its own committed row (incremental): lifecycle stages, bounded redacted stdout/stderr LINES in arrival order, parser problems, notes.
 *    A crash, timeout, kill or daemon restart therefore leaves everything recorded up to that moment, including the last confirmed stage.
 *  - Nothing raw is stored: all text passes through evidenceRedaction first (credentials masked, prompt lines masked, model output text omitted, lines bounded).
 *  - Bounded: at most EVIDENCE_LIMITS.maxEventsPerRun rows and maxStreamCharsPerRun characters per stream; what is dropped is COUNTED and recorded as a NOTE.
 *  - A write failure after launch never disturbs the running process; it is remembered and reported at the end (degraded evidence is itself evidence).
 * It knows no provider: provider wording lives in PROVIDER_RULES (executionDiagnostics.ts).
 */

export class TelemetryUnavailableError extends Error {
  constructor() { super('TELEMETRY_UNAVAILABLE'); this.name = 'TelemetryUnavailableError'; }
}

export interface RunTelemetryHandle {
  readonly correlationId: string;
  readonly observer: ProcessObserver;
  stage(stage: string, data?: Record<string, string | number | boolean | null>): void;
  /** Records the terminal facts and returns the stored classification. */
  finish(input: FinishInput): ExecutionClassification;
}

export interface FinishInput {
  lifecycleState: string | undefined;
  observed: ClassifierInput['observed'];
  note?: string;
}

export interface BeginInfo {
  subjectKind?: 'TOOL'|'TUNNEL';
  runId: string; driver: string; outputProfile: string | null; pluginId: string; operationId: string; executableSha256: string; manifestFingerprint: string;
  /** Non-sensitive launch configuration (argv TEMPLATE, identity, tier, timeout, transport, environment variable NAMES). Never the prompt. */
  config: Record<string, unknown>;
  /** The approved prompt: used ONLY to mask its lines if the CLI echoes them; never stored. */
  prompt: string;
}

const STAGE_RE = /^[A-Z][A-Z0-9_]{1,40}$/;

export class ExecutionTelemetry {
  constructor(private readonly ledger: SqliteLedger, private readonly now: () => number = Date.now) {}

  private iso(): string { return new Date(this.now()).toISOString(); }

  /** Throws TelemetryUnavailableError unless the store accepts a committed write and returns it. */
  assertWritable(): void {
    try { this.ledger.telemetryProbe(this.iso()); } catch { throw new TelemetryUnavailableError(); }
  }

  begin(info: BeginInfo): RunTelemetryHandle {
    const correlationId = newCorrelationId();
    const cfg = JSON.stringify(info.config);
    const configJson = cfg.length <= EVIDENCE_LIMITS.maxConfigJsonChars ? cfg : JSON.stringify({ _truncated: true, keys: Object.keys(info.config).slice(0, 32) });
    try {
      this.ledger.beginExecutionEvidence({
        runId: info.runId, correlationId, createdAt: this.iso(), driver: info.driver, outputProfile: info.outputProfile, pluginId: info.pluginId, operationId: info.operationId,
        executableSha256: info.executableSha256, manifestFingerprint: info.manifestFingerprint, configJson, lastStage: 'LAUNCH_INTENT_COMMITTED',
      }, info.subjectKind);
    } catch { throw new TelemetryUnavailableError(); }

    const prompt = promptLinesOf(info.prompt);
    const ledger = this.ledger; const now = this.iso.bind(this); const runId = info.runId;
    let events = 1; let degraded = 0; let notedLimit = false; let finished = false;
    const dropped = { LIFECYCLE: 0, STDOUT: 0, STDERR: 0, PARSER: 0, NOTE: 0 } as Record<EvidenceEventKind, number>;
    const streamChars = { stdout: 0, stderr: 0 }; const streamDropped = { stdout: 0, stderr: 0 };
    const RESERVE = 8; // rows kept free for the terminal facts

    const write = (kind: EvidenceEventKind, stage: string | undefined, data: string, truncated = false, terminal = false): void => {
      if (!terminal && events >= EVIDENCE_LIMITS.maxEventsPerRun - RESERVE) {
        dropped[kind] += 1;
        if (!notedLimit) { notedLimit = true; try { ledger.appendExecutionEvidence(runId, { ts: now(), kind: 'NOTE', data: 'EVIDENCE_EVENT_LIMIT_REACHED: further events are counted, not stored', truncated: true }); events += 1; } catch { degraded += 1; } }
        return;
      }
      const failedStage = stage !== undefined && stage.startsWith('FAILED_');
      try {
        ledger.appendExecutionEvidence(runId, { ts: now(), kind, ...(stage && !failedStage && STAGE_RE.test(stage) ? { stage } : {}), data: (failedStage ? `${stage} ${data}` : data).slice(0, 1000), truncated });
        events += 1;
      } catch { degraded += 1; }
    };

    const red = (v: unknown): string => redactText(typeof v === 'string' ? v : JSON.stringify(v), { promptLines: prompt, max: 240 }).text;
    const dataOf = (d?: Record<string, string | number | boolean | null>): string => (d ? Object.entries(d).slice(0, 12).map(([k, v]) => `${k.replace(/[^A-Za-z0-9_]/g, '').slice(0, 24)}=${red(v)}`).join(' ') : '');

    const decoders = { stdout: new StringDecoder('utf8'), stderr: new StringDecoder('utf8') };
    const partial = { stdout: '', stderr: '' };
    const emit = (stream: 'stdout' | 'stderr', line: string, forceTruncated = false): void => {
      if (line.trim().length === 0) return;
      const kind: EvidenceEventKind = stream === 'stdout' ? 'STDOUT' : 'STDERR';
      let text: string; let truncated = forceTruncated;
      if (stream === 'stdout') {
        const s = summarizeStdoutLine(line, { promptLines: prompt });
        text = s.text; truncated = truncated || s.truncated;
        if (s.jsonInvalid) write('PARSER', undefined, `INVALID_JSON_LINE ${text.slice(0, 200)}`, s.truncated);
      } else { const r = redactText(line, { promptLines: prompt }); text = r.text; truncated = truncated || r.truncated; }
      if (streamChars[stream] + text.length > EVIDENCE_LIMITS.maxStreamCharsPerRun) {
        if (streamDropped[stream] === 0) write('NOTE', undefined, `${stream.toUpperCase()}_BUDGET_REACHED: further ${stream} lines are counted, not stored`, true);
        streamDropped[stream] += text.length; return;
      }
      streamChars[stream] += text.length;
      write(kind, undefined, text, truncated);
    };
    const feed = (stream: 'stdout' | 'stderr', text: string): void => {
      let buf = partial[stream] + text;
      let nl: number;
      while ((nl = buf.indexOf('\n')) >= 0) { emit(stream, buf.slice(0, nl).replace(/\r$/, '')); buf = buf.slice(nl + 1); }
      if (buf.length > 4096) { emit(stream, buf.slice(0, 4096), true); buf = ''; }
      partial[stream] = buf;
    };
    const flush = (): void => { for (const s of ['stdout', 'stderr'] as const) { const tail = decoders[s].end(); if (tail) feed(s, tail); if (partial[s].length > 0) { emit(s, partial[s]); partial[s] = ''; } } };

    const observer: ProcessObserver = {
      lifecycle: (stage, data) => { try { write('LIFECYCLE', stage, dataOf(data)); } catch { degraded += 1; } },
      chunk: (stream, bytes) => { try { feed(stream, decoders[stream].write(Buffer.from(bytes))); } catch { degraded += 1; } },
    };

    write('LIFECYCLE', 'TELEMETRY_STARTED', `driver=${red(info.driver)} operation=${red(info.operationId)} exe=${info.executableSha256.slice(0, 12)}`);

    return {
      correlationId,
      observer,
      stage: (stage, data) => write('LIFECYCLE', stage, dataOf(data)),
      finish: (input) => {
        if (!finished) {
          finished = true;
          flush();
          if (streamDropped.stdout > 0 || streamDropped.stderr > 0) write('NOTE', undefined, `OUTPUT_NOT_STORED stdout_chars=${streamDropped.stdout} stderr_chars=${streamDropped.stderr}`, true, true);
          const lost = Object.values(dropped).reduce((a, b) => a + b, 0);
          if (lost > 0) write('NOTE', undefined, `EVENTS_NOT_STORED count=${lost}`, true, true);
          if (degraded > 0) write('NOTE', undefined, `EVIDENCE_WRITE_FAILURES count=${degraded}`, true, true);
          if (input.note) write('NOTE', undefined, red(input.note), false, true);
        }
        const rows = ledger.getExecutionEvidence(runId);
        const cls = classifyExecution({
          outputProfile: info.outputProfile, lifecycleState: input.lifecycleState, observed: input.observed, events: rows?.events ?? [], lastStage: rows?.header.lastStage ?? 'LAUNCH_INTENT_COMMITTED',
        });
        try { ledger.finalizeExecutionEvidence(runId, JSON.stringify(cls), now()); } catch { /* the export recomputes */ }
        return cls;
      },
    };
  }

  /** The category + correlation id the application shows for a run, or undefined when it did not fail / has no evidence. */
  describeFailure(runId: string, lifecycleState: string): ExecutionFailureView | undefined {
    let rec;
    try { rec = this.ledger.getExecutionEvidence(runId); } catch { return undefined; }
    if (!rec) return undefined;
    const cls = this.classificationOf(rec.header.classificationJson, rec.header.outputProfile, lifecycleState, rec.events, rec.header.lastStage).cls;
    if (cls.category === null) return undefined;
    return { category: cls.category, basis: cls.basis, causeDetermined: cls.causeDetermined, correlationId: rec.header.correlationId };
  }

  private classificationOf(stored: string | null, outputProfile: string | null, lifecycleState: string | undefined, events: readonly ExecutionEvidenceEventRow[], lastStage: string): { cls: ExecutionClassification; at: 'FINALIZATION' | 'EXPORT' } {
    if (stored) {
      try { const p = ExecutionClassificationSchema.safeParse(JSON.parse(stored)); if (p.success) return { cls: p.data, at: 'FINALIZATION' }; } catch { /* recompute */ }
    }
    // Never finalized (daemon died, hard crash): classify from what was durably recorded.
    return { cls: classifyExecution({ outputProfile, lifecycleState, observed: { kind: 'NONE' }, events, lastStage }), at: 'EXPORT' };
  }

  /** The shareable redacted export of one execution (by run id, correlation id, or the latest). */
  exportEvidence(key: { runId?: string; correlationId?: string }, lifecycleState: string): ExecutionEvidenceExport | undefined {
    const runId = key.runId ?? this.ledger.findExecutionEvidenceRun(key.correlationId);
    if (!runId) return undefined;
    const rec = this.ledger.getExecutionEvidence(runId);
    if (!rec) return undefined;
    const { cls, at } = this.classificationOf(rec.header.classificationJson, rec.header.outputProfile, lifecycleState, rec.events, rec.header.lastStage);
    let launch: Record<string, unknown> = {};
    try { launch = JSON.parse(rec.header.configJson) as Record<string, unknown>; } catch { launch = { _unreadable: true }; }
    const notes: string[] = [];
    if (!rec.header.finalizedAt) notes.push('NOT_FINALIZED: no terminal record was written (crash, kill or restart); classification computed from the recorded evidence');
    if (rec.events.some((e) => e.truncated)) notes.push('SOME_LINES_TRUNCATED: marked per event');
    notes.push('REDACTED: credentials, prompt text and model output text are never stored; opaque 32+ character strings, e-mail addresses and profile names are masked');
    return {
      schemaVersion: 1, correlationId: rec.header.correlationId, runId, exportedAt: this.iso(), driver: rec.header.driver, outputProfile: rec.header.outputProfile, operationId: rec.header.operationId,
      executableSha256: rec.header.executableSha256, launch, lifecycleState, lastStage: rec.header.lastStage, classification: cls, classificationComputedAt: at,
      // defense in depth: stored text is already redacted; the export redacts it again
      events: rec.events.map((e) => ({ seq: e.seq, ts: e.ts, kind: e.kind, stage: e.stage, data: redactText(e.data, { max: 1000 }).text, truncated: e.truncated })),
      notes,
    };
  }

  /** Retention rule: evidence older than EVIDENCE_LIMITS.retentionDays is deleted (called at daemon start). */
  purgeExpired(): number {
    return this.ledger.purgeExecutionEvidence(new Date(this.now() - EVIDENCE_LIMITS.retentionDays * 86_400_000).toISOString());
  }
}
