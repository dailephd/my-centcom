import { createHash, randomBytes } from 'node:crypto';
import {
  assertValidLifecycleTransition,
  PrepareIntentRequestV1,
  RunLifecycleState,
} from '@my-centcom/contracts';
import { DecisionPlan, DecisionResult, LifecycleStateName, RunRow, SqliteLedger } from '../storage/sqliteLedger.js';
import type { ApprovalRow, RunDetail } from '../storage/sqliteLedger.js';

/**
 * C05 durable intent coordinator. Decides lifecycle, idempotency, approval and cancellation;
 * persists only via C09. No driver, process, shell or executor is reachable from this module.
 * A QUEUED run is never started here: launching belongs to a later (B03) component.
 */

export class IdempotencyConflictError extends Error {
  constructor() {
    super('IDEMPOTENCY_CONFLICT');
    this.name = 'IdempotencyConflictError';
  }
}

/** Narrow policy seam to C03; the coordinator never sees tokens, roots or the resolver. */
export interface ApprovalPolicy {
  authorize(principalId: string, projectId: string, pluginId: string, operationId: string): boolean;
  verifyApprovalProof(run: RunDetail, approval: ApprovalRow, presentedCode: string, requireUnconsumed: boolean): boolean;
}

export interface PrepareOutcome {
  runId: string;
  duplicate: boolean;
  createdAt: string;
}

export type DecisionOutcome =
  | { kind: 'NOT_FOUND' }
  | { kind: 'DENIED'; code: 'APPROVAL_DENIED' | 'GRANT_DENIED' }
  | { kind: 'CONFLICT' }
  | { kind: 'OK'; runId: string; lifecycleState: 'QUEUED' | 'CANCELLED'; updatedAt: string; duplicate: boolean };

/** States that imply a process may have been launched; uncertain after a restart. */
export const RESTART_UNCERTAIN_STATES: readonly LifecycleStateName[] = [
  'STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED',
];

export function computeRequestFingerprint(
  principalId: string, req: PrepareIntentRequestV1
): string {
  const promptB64 = Buffer.from(req.params.prompt, 'utf8').toString('base64');
  return createHash('sha256')
    .update(JSON.stringify([principalId, req.projectId, req.pluginId, req.operationId, req.requestId, req.idempotencyKey, promptB64]))
    .digest('hex');
}

/** Validates each hop through the shared lifecycle table and returns the ordered states to record. */
export function validatedPath(
  from: RunLifecycleState, hops: ReadonlyArray<{ state: RunLifecycleState; reason: string }>
): Array<{ state: LifecycleStateName; reason: string }> {
  let cur = from;
  for (const h of hops) {
    assertValidLifecycleTransition(cur, h.state);
    cur = h.state;
  }
  return hops.map((h) => ({ state: h.state as LifecycleStateName, reason: h.reason }));
}

export class DurableIntentCoordinator {
  constructor(
    private readonly ledger: SqliteLedger,
    private readonly now: () => number = Date.now,
    private readonly policy?: ApprovalPolicy
  ) {}

  prepareIntent(principalId: string, req: PrepareIntentRequestV1): PrepareOutcome {
    // Lifecycle is validated against the frozen transition table before anything is persisted.
    const states = validatedPath('CREATED', [
      { state: 'AWAITING_USER_APPROVAL', reason: 'USER_APPROVAL_REQUIRED' },
    ]);

    const nowIso = new Date(this.now()).toISOString();
    const result = this.ledger.reserveIntent({
      runId: `run.${randomBytes(16).toString('hex')}`,
      principalId,
      requestId: req.requestId,
      idempotencyKey: req.idempotencyKey,
      fingerprint: computeRequestFingerprint(principalId, req),
      projectId: req.projectId,
      pluginId: req.pluginId,
      operationId: req.operationId,
      promptText: req.params.prompt,
      states: [{ state: 'CREATED', reason: 'INTENT_RESERVED' }, ...states],
      nowIso,
    });
    if (result.kind === 'CONFLICT') throw new IdempotencyConflictError();
    return {
      runId: result.run.runId,
      duplicate: result.kind === 'DUPLICATE',
      createdAt: result.run.createdAt,
    };
  }

  getStatus(principalId: string, runId: string): RunRow | undefined {
    return this.ledger.getRunForPrincipal(principalId, runId);
  }

  /**
   * One-time approval: consumes a trusted-challenge proof and records QUEUED, atomically.
   * Nothing is launched; the proof (never the request's own flag) is the approval decision.
   */
  approveRun(principalId: string, runId: string, approvalId: string, approvalCode: string, reason: 'TRUSTED_LOCAL_CHALLENGE' | 'USER_RUN_CLICK' | 'LOCAL_RISK_CONFIRMATION' = 'TRUSTED_LOCAL_CHALLENGE'): DecisionOutcome {
    const policy = this.policy;
    if (!policy) return { kind: 'DENIED', code: 'APPROVAL_DENIED' };
    const nowIso = new Date(this.now()).toISOString();
    const res = this.ledger.applyDecision(principalId, runId, approvalId, nowIso, (run, approval): DecisionPlan => {
      if (run.lifecycleState === 'QUEUED') {
        // Exact replay of an already-consumed proof for this same principal and run.
        if (approval && approval.consumedAt !== null && policy.verifyApprovalProof(run, approval, approvalCode, false)) {
          return { kind: 'REPLAY' };
        }
        return { kind: 'REJECT', code: 'CONFLICT' };
      }
      if (run.lifecycleState !== 'AWAITING_USER_APPROVAL') return { kind: 'REJECT', code: 'CONFLICT' };
      if (!approval || !policy.verifyApprovalProof(run, approval, approvalCode, true)) {
        return { kind: 'REJECT', code: 'APPROVAL_DENIED' };
      }
      if (!policy.authorize(run.principalId, run.projectId, run.pluginId, run.operationId)) {
        return { kind: 'REJECT', code: 'GRANT_DENIED' };
      }
      return {
        kind: 'APPLY',
        consumeApproval: true,
        states: validatedPath(run.lifecycleState, [{ state: 'QUEUED', reason }]),
      };
    });
    return this.mapDecision(res, 'QUEUED');
  }

  /**
   * Cancel a pending or never-started queued run. No process host exists, so no termination is
   * claimed. Anything that may have been executing fails closed (409) instead of "cancelled".
   */
  cancelRun(principalId: string, runId: string): DecisionOutcome {
    const nowIso = new Date(this.now()).toISOString();
    const res = this.ledger.applyDecision(principalId, runId, undefined, nowIso, (run): DecisionPlan => {
      switch (run.lifecycleState) {
        case 'CANCELLED':
          return { kind: 'REPLAY' };
        case 'CREATED':
        case 'AWAITING_USER_APPROVAL':
          return { kind: 'APPLY', states: validatedPath(run.lifecycleState, [{ state: 'CANCELLED', reason: 'USER_CANCELLED_BEFORE_START' }]) };
        case 'QUEUED':
          return {
            kind: 'APPLY',
            states: validatedPath('QUEUED', [
              { state: 'CANCEL_REQUESTED', reason: 'USER_CANCEL_REQUESTED' },
              { state: 'CANCELLED', reason: 'CANCELLED_NO_PROCESS_STARTED' },
            ]),
          };
        default:
          return { kind: 'REJECT', code: 'CONFLICT' };
      }
    });
    return this.mapDecision(res, 'CANCELLED');
  }

  private mapDecision(res: DecisionResult, expected: 'QUEUED' | 'CANCELLED'): DecisionOutcome {
    switch (res.kind) {
      case 'NOT_FOUND':
        return { kind: 'NOT_FOUND' };
      case 'REJECTED':
        return res.code === 'APPROVAL_DENIED' || res.code === 'GRANT_DENIED'
          ? { kind: 'DENIED', code: res.code }
          : { kind: 'CONFLICT' };
      case 'APPLIED':
      case 'REPLAY':
        return {
          kind: 'OK',
          runId: res.run.runId,
          lifecycleState: expected,
          updatedAt: res.run.updatedAt,
          duplicate: res.kind === 'REPLAY',
        };
    }
  }

  /**
   * Startup reconciliation. Possibly-executing states become UNKNOWN once, each hop validated by the
   * shared lifecycle table; nothing is relaunched, queued, completed or failed. Pending and
   * never-started queued runs are left exactly as they are.
   */
  recoverOnStartup(): number {
    return this.ledger.recoverUncertainRuns(
      RESTART_UNCERTAIN_STATES,
      (from, to) => assertValidLifecycleTransition(from, to),
      'RESTART_UNCERTAIN',
      new Date(this.now()).toISOString()
    );
  }
}
