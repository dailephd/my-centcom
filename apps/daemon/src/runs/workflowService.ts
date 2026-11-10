import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { CAPTURE_TTL_MS, CaptureFidelitySchema, SCHEMA_VERSION_V1, TabBindingV1Schema, type ActivityResponse, type CaptureFidelity, type TabBindingV1, type WorkflowCurrentResponseV1 } from '@my-centcom/contracts';
import { redactText } from '../runtime/evidenceRedaction.js';
import type { PairedAuthority, ConsentMode } from '../projects/pairedAuthority.js';
import type { CaptureRow, ReturnStateName, SqliteLedger, ReturnSnapshotRow } from '../storage/sqliteLedger.js';
import type { Sealer } from '../storage/protectedSecrets.js';
import { DurableIntentCoordinator, IdempotencyConflictError } from './durableIntentCoordinator.js';
import type { ExecutionTelemetry } from '../storage/executionTelemetry.js';

/**
 * C05 durable workflow (SW-062). The daemon's SQLite is the single source of truth for "where is the user in capture -> run -> return"; the MV3 worker is
 * a stateless handler that can be killed at any time and resumes from here. This module DRIVES the existing coordinator (it never writes lifecycle itself)
 * and the existing C03 authority (it never decides admission itself):
 *
 *  - a capture is stored encrypted, bound to the exact tab/document of the gesture, TTL-limited, and can feed exactly ONE run;
 *  - runCapture() is idempotent per capture (the request and idempotency keys are derived from the capture id): a duplicate click, a retry after a lost
 *    reply or a worker restart can never create a second run, and a run is never re-dispatched;
 *  - when C03 says the admitting grant is RUN_CLICK (trusted local setup, verified read only) the user's Run click is the per-run consent: a single-use
 *    approval challenge is issued and consumed in-process (never on the wire). Anything else stays AWAITING_USER_APPROVAL for the separate local confirmation;
 *  - the return has its own append-only state machine (RETURN_READY / INSERTED_UNSENT / RETURN_STALE / INSERT_FAILED), separate from the run lifecycle.
 */

export type WorkflowError =
  | 'CAPTURE_NOT_FOUND' | 'CAPTURE_EXPIRED' | 'CAPTURE_CONFLICT' | 'CAPTURE_INVALID' | 'GRANT_DENIED' | 'NOT_FOUND' | 'RETURN_NOT_AVAILABLE'
  | 'RETURN_CHANGED' | 'ALREADY_INSERTED' | 'STATE_CONFLICT' | 'SEAL_FAILED' | 'RUN_NOT_RUNNABLE';

export class WorkflowRefusal extends Error {
  constructor(public readonly code: WorkflowError) { super(code); this.name = 'WorkflowRefusal'; }
}

const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
const TERMINAL = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN']);

/** `fidelity` (SW-065) is sealed with the text; a capture sealed before SW-065 has none and was always a rendered selection. */
interface SealedCapture { text: string; binding: TabBindingV1; fidelity: CaptureFidelity; lineEndingsNormalized: number }

export class WorkflowService {
  constructor(
    private readonly ledger: SqliteLedger,
    private readonly authority: PairedAuthority,
    private readonly coordinator: DurableIntentCoordinator,
    private readonly sealer: () => Sealer,
    private readonly now: () => number = Date.now,
    /** SW-068: lets the workflow show a failed execution's category and correlation id directly. */
    private readonly telemetry?: ExecutionTelemetry,
    private readonly presentation?: (pluginId:string, operationId:string) => {agentLabel:string;coding:boolean;strictReady?:boolean} | undefined,
  ) {}

  private iso(): string { return new Date(this.now()).toISOString(); }

  private openCapture(c: CaptureRow): SealedCapture {
    let v: unknown;
    try { v = this.sealer().open(c.sealed); } catch { throw new WorkflowRefusal('SEAL_FAILED'); }
    const o = v as Partial<SealedCapture> | null;
    const b = TabBindingV1Schema.safeParse(o?.binding);
    const f = o?.fidelity === undefined ? { success: true as const, data: 'CAPTURED_RENDERED_TEXT' as const } : CaptureFidelitySchema.safeParse(o.fidelity);
    if (!o || typeof o.text !== 'string' || !b.success || !f.success || sha(o.text) !== c.sha256) throw new WorkflowRefusal('SEAL_FAILED');
    // SW-066: a capture sealed before this field existed had no normalization recorded (a rendered selection never had any; an older paste is reported as 0 = not recorded).
    const n = typeof o.lineEndingsNormalized === 'number' && Number.isSafeInteger(o.lineEndingsNormalized) && o.lineEndingsNormalized >= 0 ? o.lineEndingsNormalized : 0;
    return { text: o.text, binding: b.data, fidelity: f.data, lineEndingsNormalized: n };
  }

  storeCapture(principalId: string, input: { text: string; sha256: string; bytes: number; binding: TabBindingV1; fidelity: CaptureFidelity; lineEndingsNormalized?: number; editOf?:string }): { captureId: string; createdAt: string; expiresAt: string; duplicate: boolean; sha256: string; bytes: number } {
    // The worker's digest is re-verified here: the daemon never stores text under a digest it did not compute itself.
    if (sha(input.text) !== input.sha256 || Buffer.byteLength(input.text, 'utf8') !== input.bytes || input.text.trim().length === 0) throw new WorkflowRefusal('CAPTURE_INVALID');
    // A pasted capture is normalized to LF by the panel; a CR here means a producer skipped that step (never stored, never guessed).
    if (input.fidelity === 'PASTED_PLAIN_TEXT' && input.text.includes('\r')) throw new WorkflowRefusal('CAPTURE_INVALID');
    // SW-066: only a pasted capture can have had line endings normalized; a rendered selection is never rewritten, so a non-zero count there is a producer bug.
    const normalized = input.lineEndingsNormalized ?? 0;
    if (normalized > 0 && input.fidelity !== 'PASTED_PLAIN_TEXT') throw new WorkflowRefusal('CAPTURE_INVALID');
    if (input.fidelity === 'EDITED_TASK_TEXT') {
      const parent = input.editOf ? this.ledger.getCapture(principalId,input.editOf) : undefined;
      if (!parent || parent.consumedRunId || parent.dismissedAt || Date.parse(parent.expiresAt) <= this.now() || this.ledger.latestCapture(principalId)?.captureId !== parent.captureId) throw new WorkflowRefusal('CAPTURE_CONFLICT');
      if (JSON.stringify(this.openCapture(parent).binding) !== JSON.stringify(TabBindingV1Schema.parse(input.binding))) throw new WorkflowRefusal('CAPTURE_CONFLICT');
    } else if (input.editOf) throw new WorkflowRefusal('CAPTURE_INVALID');
    this.ledger.purgeExpiredCaptures(this.iso());
    const b = input.binding;
    // The id of a rendered-selection capture is unchanged from SW-062; a pasted capture of the same bytes in the same document is a DIFFERENT capture.
    const idParts: unknown[] = [principalId, input.sha256, b.tabId, b.windowId, b.documentId, b.nonce, b.sourceUrl];
    if (input.fidelity !== 'CAPTURED_RENDERED_TEXT') idParts.push(input.fidelity);
    if (input.editOf) idParts.push(input.editOf);
    const captureId = `cap.${sha(JSON.stringify(idParts)).slice(0, 32)}`;
    let sealed: Uint8Array;
    try { sealed = this.sealer().seal({ text: input.text, binding: b, fidelity: input.fidelity, lineEndingsNormalized: normalized }); } catch { throw new WorkflowRefusal('SEAL_FAILED'); }
    const nowMs = this.now();
    const { row, duplicate } = this.ledger.storeCapture({ captureId, principalId, sha256: input.sha256, bytes: input.bytes, sealed, createdAt: new Date(nowMs).toISOString(), expiresAt: new Date(nowMs + CAPTURE_TTL_MS).toISOString() });
    return { captureId: row.captureId, createdAt: row.createdAt, expiresAt: row.expiresAt, duplicate, sha256: row.sha256, bytes: row.bytes };
  }

  /** Idempotent capture -> run. `launch` is true ONLY for the single call whose approval committed QUEUED. */
  runCapture(principalId: string, captureId: string, op: { projectId: string; pluginId: string; operationId: string }):
    { runId: string; lifecycleState: string; duplicate: boolean; consent: ConsentMode; effectClass: string; launch: boolean } {
    const c = this.ledger.getCapture(principalId, captureId);
    if (!c || c.dismissedAt !== null) throw new WorkflowRefusal('CAPTURE_NOT_FOUND');
    if (c.consumedRunId === null && Date.parse(c.expiresAt) <= this.now()) throw new WorkflowRefusal('CAPTURE_EXPIRED');
    if (!this.authority.authorize(principalId, op.projectId, op.pluginId, op.operationId)) throw new WorkflowRefusal('GRANT_DENIED');
    const effectClass = this.authority.effectClassOf(op.pluginId, op.operationId) ?? 'read';
    const consent = this.authority.consentModeFor(principalId, op.projectId, op.pluginId, op.operationId);
    const { text } = this.openCapture(c);
    let out: { runId: string; duplicate: boolean };
    try {
      out = this.coordinator.prepareIntent(principalId, {
        schemaVersion: SCHEMA_VERSION_V1, requestId: `req.${captureId}`, idempotencyKey: `idem.${captureId}`, projectId: op.projectId, pluginId: op.pluginId, operationId: op.operationId,
        params: { prompt: text }, requestedAt: this.iso(), requiresUserApproval: true,
      } as Parameters<DurableIntentCoordinator['prepareIntent']>[1]);
    } catch (e) {
      if (e instanceof IdempotencyConflictError) throw new WorkflowRefusal('CAPTURE_CONFLICT'); // the same capture was already used for a different operation
      throw e;
    }
    const bound = this.ledger.bindCaptureRun(principalId, captureId, out.runId, consent);
    if (bound !== out.runId) throw new WorkflowRefusal('CAPTURE_CONFLICT');
    let launch = false;
    let state = this.coordinator.getStatus(principalId, out.runId)?.lifecycleState ?? 'UNKNOWN';
    if (consent === 'RUN_CLICK' && state === 'AWAITING_USER_APPROVAL') {
      // The user's own Run click is the consent for this verified read operation. The proof is single-use, fingerprint-bound, and never leaves the process.
      const a = this.authority.issueLocalApprovalChallenge({ principalId, runId: out.runId });
      const d = this.coordinator.approveRun(principalId, out.runId, a.approvalId, a.approvalCode, 'USER_RUN_CLICK');
      if (d.kind === 'OK' && d.lifecycleState === 'QUEUED' && !d.duplicate) launch = true;
      state = this.coordinator.getStatus(principalId, out.runId)?.lifecycleState ?? state;
    }
    return { runId: out.runId, lifecycleState: state, duplicate: out.duplicate, consent, effectClass, launch };
  }

  /** Trusted LOCAL confirmation of a pending (non-run-click) run. Reachable only from the local admin channel, never from the browser. */
  confirmLocally(principalId: string, runId: string): { lifecycleState: string; launch: boolean } {
    const run = this.ledger.getRunDetailForPrincipal(principalId, runId);
    if (!run) throw new WorkflowRefusal('NOT_FOUND');
    if (run.lifecycleState !== 'AWAITING_USER_APPROVAL') throw new WorkflowRefusal('RUN_NOT_RUNNABLE');
    let a;
    try { a = this.authority.issueLocalApprovalChallenge({ principalId, runId }); } catch { throw new WorkflowRefusal('GRANT_DENIED'); }
    const d = this.coordinator.approveRun(principalId, runId, a.approvalId, a.approvalCode, 'LOCAL_RISK_CONFIRMATION');
    if (d.kind !== 'OK') throw new WorkflowRefusal(d.kind === 'DENIED' ? 'GRANT_DENIED' : 'STATE_CONFLICT');
    return { lifecycleState: d.lifecycleState, launch: !d.duplicate };
  }

  pendingConfirmations(principalId: string): Array<{ runId: string; projectId: string; pluginId: string; operationId: string; effectClass: string; createdAt: string; promptBytes: number }> {
    const c = this.ledger.latestCapture(principalId); // the one current workflow item; older pending runs are visible to the operator console
    const out: Array<{ runId: string; projectId: string; pluginId: string; operationId: string; effectClass: string; createdAt: string; promptBytes: number }> = [];
    if (c?.consumedRunId) {
      const r = this.ledger.getRunDetailForPrincipal(principalId, c.consumedRunId);
      if (r && r.lifecycleState === 'AWAITING_USER_APPROVAL') out.push({ runId: r.runId, projectId: r.projectId, pluginId: r.pluginId, operationId: r.operationId, effectClass: this.authority.effectClassOf(r.pluginId, r.operationId) ?? 'UNKNOWN', createdAt: r.createdAt, promptBytes: c.bytes });
    }
    return out;
  }

  /** Called after the immutable return snapshot exists: its first target is the tab/document the run departed from (if it came from a capture). */
  ensureOriginTarget(principalId: string, snapshot: ReturnSnapshotRow): void {
    if (this.ledger.latestReturnTarget(snapshot.returnId)) return;
    const cap = this.captureOfRun(principalId, snapshot.runId);
    if (!cap) return;
    const { binding } = this.openCapture(cap);
    this.ledger.appendReturnTarget(snapshot.returnId, 'ORIGIN', this.sealer().seal(binding), this.iso());
  }

  private captureOfRun(principalId: string, runId: string): CaptureRow | undefined {
    return this.ledger.getCaptureByRun(principalId, runId);
  }

  private targetOf(returnId: string): { binding: TabBindingV1; sequenceNo: number } | undefined {
    const t = this.ledger.latestReturnTarget(returnId);
    if (!t) return undefined;
    let v: unknown;
    try { v = this.sealer().open(t.sealed); } catch { return undefined; }
    const b = TabBindingV1Schema.safeParse(v);
    return b.success ? { binding: b.data, sequenceNo: t.sequenceNo } : undefined;
  }

  private snapshotFor(principalId: string, returnId: string): ReturnSnapshotRow {
    const snap = this.ledger.getReturnSnapshotById(principalId, returnId);
    if (!snap) throw new WorkflowRefusal('RETURN_NOT_AVAILABLE');
    return snap;
  }

  /** Records what the worker observed. INSERTED_UNSENT is terminal: a return is never inserted twice, even after any restart. */
  recordReceipt(principalId: string, returnId: string, r: { state: 'INSERTED_UNSENT' | 'RETURN_STALE' | 'INSERT_FAILED'; code?: string; editor?: string; sha256: string }): ReturnStateName {
    const snap = this.snapshotFor(principalId, returnId);
    if (snap.sha256 !== r.sha256) throw new WorkflowRefusal('RETURN_CHANGED');
    const res = this.ledger.appendReturnReceipt(returnId, r.state, r.code ?? null, r.editor ?? null, this.iso(), (cur) => cur !== 'INSERTED_UNSENT');
    if (res.kind === 'REJECTED') throw new WorkflowRefusal('ALREADY_INSERTED');
    return res.state;
  }

  /** The user's explicit choice of a NEW target for the SAME immutable result. The CLI is not re-run; validation of the tab happens in the worker first. */
  rebind(principalId: string, returnId: string, sha256: string, binding: TabBindingV1): number {
    const snap = this.snapshotFor(principalId, returnId);
    if (snap.sha256 !== sha256) throw new WorkflowRefusal('RETURN_CHANGED');
    const cur = this.ledger.latestReturnReceipt(returnId)?.state ?? 'RETURN_READY';
    if (cur === 'INSERTED_UNSENT') throw new WorkflowRefusal('ALREADY_INSERTED');
    const seq = this.ledger.appendReturnTarget(returnId, 'USER_REBIND', this.sealer().seal(binding), this.iso());
    this.ledger.appendReturnReceipt(returnId, 'RETURN_READY', 'USER_REBIND', null, this.iso(), (c) => c !== 'INSERTED_UNSENT');
    return seq;
  }

  setPreference(principalId: string, p: { projectId: string; pluginId: string; operationId: string }): boolean {
    if (!this.authority.authorize(principalId, p.projectId, p.pluginId, p.operationId)) return false;
    this.ledger.setPreference(principalId, p, this.iso());
    return true;
  }

  dismiss(principalId: string, captureId: string): boolean {
    return this.ledger.dismissCapture(principalId, captureId, this.iso());
  }

  current(principalId: string): WorkflowCurrentResponseV1 {
    const seen = new Set<string>();
    const operations: WorkflowCurrentResponseV1['operations'] = [];
    for (const g of this.ledger.listActiveGrants(principalId, this.iso())) {
      const k = JSON.stringify([g.projectId, g.pluginId, g.operationId]);
      if (seen.has(k) || !this.authority.authorize(principalId, g.projectId, g.pluginId, g.operationId)) continue;
      seen.add(k);
      operations.push({ projectId: g.projectId, pluginId: g.pluginId, operationId: g.operationId, effectClass: (this.authority.effectClassOf(g.pluginId, g.operationId) ?? 'read') as 'read', consent: this.authority.consentModeFor(principalId, g.projectId, g.pluginId, g.operationId), expiresAt: g.expiresAt });
      const option = operations[operations.length-1]!;
      option.projectLabel = basename(this.ledger.getProjectRoot(g.projectId) ?? 'Registered project').slice(0,120);
      Object.assign(option, this.presentation?.(g.pluginId,g.operationId));
    }
    const pref = this.ledger.getPreference(principalId);
    const preferred = pref && operations.some((o) => o.projectId === pref.projectId && o.pluginId === pref.pluginId && o.operationId === pref.operationId)
      ? pref : operations[0] ? { projectId: operations[0].projectId, pluginId: operations[0].pluginId, operationId: operations[0].operationId } : null;

    let capture: WorkflowCurrentResponseV1['capture'] = null;
    let run: WorkflowCurrentResponseV1['run'] = null;
    let ret: WorkflowCurrentResponseV1['ret'] = null;
    const c = this.ledger.latestCapture(principalId);
    if (c) {
      const expired = c.consumedRunId === null && Date.parse(c.expiresAt) <= this.now();
      let opened: SealedCapture | undefined;
      try { opened = this.openCapture(c); } catch { opened = undefined; }
      if (opened) {
        capture = { captureId: c.captureId, text: expired ? '' : opened.text, sha256: c.sha256, bytes: c.bytes, createdAt: c.createdAt, expiresAt: c.expiresAt, state: c.consumedRunId ? 'DISPATCHED' : expired ? 'EXPIRED' : 'CAPTURED', binding: opened.binding, fidelity: opened.fidelity, lineEndingsNormalized: opened.lineEndingsNormalized };
      }
      if (c.consumedRunId) {
        const r = this.ledger.getRunForPrincipal(principalId, c.consumedRunId);
        if (r) run = { runId: r.runId, lifecycleState: r.lifecycleState as never, updatedAt: r.updatedAt, consent: c.consentMode ?? 'LOCAL_CONFIRM', failure: (r.lifecycleState === 'FAILED' || r.lifecycleState === 'UNKNOWN' || r.lifecycleState === 'COMPLETED' || r.lifecycleState === 'CANCELLED') ? (this.telemetry?.describeFailure(r.runId, r.lifecycleState) ?? null) : null };
        const snap = r && r.lifecycleState === 'COMPLETED' ? this.ledger.getReturnSnapshot(principalId, r.runId) : undefined;
        const target = snap ? this.targetOf(snap.returnId) : undefined;
        if (snap && target) {
          const rc = this.ledger.latestReturnReceipt(snap.returnId);
          ret = { returnId: snap.returnId, sha256: snap.sha256, bytes: snap.bytes, text: snap.text, state: rc?.state ?? 'RETURN_READY', code: rc?.code ?? null, binding: target.binding, rebinds: this.ledger.countReturnTargets(snap.returnId) - 1 };
        }
      }
    }
    return { schemaVersion: SCHEMA_VERSION_V1, operations, preferred, capture, run, ret };
  }

  /** Meaningful durable-state revision. Observation time is deliberately absent: quiet health does not manufacture activity. */
  revision(principalId:string, snapshot = this.current(principalId)): string {
    return sha(JSON.stringify([snapshot, snapshot.run ? this.ledger.activityCursor(snapshot.run.runId) : null]));
  }

  /** Authenticated, principal-scoped projection of durable lifecycle, process and coding evidence.
   * Only fixed vocabulary is exposed from coding records; never detailJson, paths, patches or model text.
   * Process text has already been redacted before persistence; redact again and remove terminal markup.
   */
  activity(principalId: string, runId: string, cursor: string): ActivityResponse {
    const run = this.ledger.getRunForPrincipal(principalId, runId);
    if (!run) throw new WorkflowRefusal('NOT_FOUND');
    const rows = this.ledger.activityRows(runId);
    const safe = (s: string) => redactText(s.replace(/(?:[A-Za-z]:[\\/]|\/home\/|\/Users\/)[^\s"']+/g, '[PRIVATE_PATH]').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').replace(/<[^>]*>/g, '[MARKUP]'), { max: 240 }).text;
    const vocabulary = (s: string) => /^[A-Z][A-Z0-9_.:-]{0,63}$/.test(s) ? s : 'RECORD_REDACTED';
    const all: ActivityResponse['events'] = [
      ...rows.lifecycle.map(r => ({ id: `L:${r.seq}`, ts: r.ts, component: 'C05' as const, severity: (['FAILED', 'UNKNOWN'].includes(r.state) ? 'ERROR' : 'INFO') as 'ERROR' | 'INFO', status: 'OBSERVED' as const, kind: vocabulary(r.state), summary: vocabulary(r.state), runId })),
      ...rows.execution.map(r => ({ id: `E:${r.seq}`, ts: r.ts, component: 'C06' as const, severity: (r.kind === 'STDERR' ? 'WARN' : 'INFO') as 'WARN' | 'INFO', status: 'OBSERVED' as const, kind: vocabulary(r.kind), summary: safe(`${r.stage ?? ''} ${r.data}`), runId })),
      ...rows.coding.map(r => ({ id: `C:${r.seq}`, ts: r.ts, component: 'C07' as const, severity: (r.decision === 'DENIED' ? 'WARN' : 'INFO') as 'WARN' | 'INFO', status: 'OBSERVED' as const, kind: vocabulary(r.event), summary: `${vocabulary(r.event)} ${r.decision === 'DENIED' ? 'DENIED' : r.decision === 'ALLOWED' ? 'ALLOWED' : ''}`, runId })),
    ];
    const since = cursor.split(':').map(Number);
    const index = (id: string) => id[0] === 'L' ? 0 : id[0] === 'E' ? 1 : 2;
    const fresh = all.filter(e => Number(e.id.slice(2)) > (since[index(e.id)] ?? 0));
    fresh.sort((a,b) => a.ts.localeCompare(b.ts) || a.id[0]!.localeCompare(b.id[0]!) || Number(a.id.slice(2))-Number(b.id.slice(2)));
    return { schemaVersion: 1, runId, cursor: rows.cursor, collectedAt: this.iso(), daemonVersion: '0.3.0-sw097-r1',
      phase: run.lifecycleState, startedAt: run.createdAt, truncated: fresh.length > 80 || rows.truncated, events: fresh.slice(-80) };
  }

  isTerminal(state: string): boolean { return TERMINAL.has(state); }
}
