import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import type { CodingEffectClassName, CodingGrantRow, CodingOperationName, SqliteLedger } from '../storage/sqliteLedger.js';

/**
 * C03 CODING-WORKFLOW AUTHORITY (SW-080). Six DISTINCT operation authorities, none of which implies another:
 *
 *   INSPECT   read         inspect the repository through the read-only MCP surface
 *   PROPOSE   propose      submit an immutable change proposal (never modifies the project)
 *   APPLY     write_project apply ONE approved proposal (single use, bound to the proposal digest)
 *   TEST      execute      run ONE reviewed test profile against the applied bytes (bound to a proposal and a profile id)
 *   GIT_READ  read         read Git status and diffs
 *   COMMIT    git_commit   create a Git commit of ONE verified proposal (single use, bound to the proposal digest)
 *
 * Every grant is scoped to a principal, a project, ONE run, ONE operation and the matching effect class, has a bounded lifetime, can be revoked and leaves durable, hash-chained
 * evidence (the ledger's coding_events) for every issue, decision, consumption and revocation. A decision whose evidence cannot be written is a denial (fail closed).
 * Application-level authorization only: this is NOT operating-system containment (that is the restricted execution identity's job). There is no default grant, no ranking of
 * operations and no way for a request, a prompt or a model to choose its own scope.
 */

export const CODING_OPERATIONS: readonly CodingOperationName[] = Object.freeze(['INSPECT', 'PROPOSE', 'APPLY', 'TEST', 'GIT_READ', 'COMMIT']);
export const CODING_EFFECT: Readonly<Record<CodingOperationName, CodingEffectClassName>> = Object.freeze({
  INSPECT: 'read', PROPOSE: 'propose', APPLY: 'write_project', TEST: 'execute', GIT_READ: 'read', COMMIT: 'git_commit',
});
const MIN = 60_000;
export const CODING_MAX_LIFETIME_MS: Readonly<Record<CodingOperationName, number>> = Object.freeze({ INSPECT: 15 * MIN, PROPOSE: 15 * MIN, APPLY: 10 * MIN, TEST: 15 * MIN, GIT_READ: 15 * MIN, COMMIT: 10 * MIN });
const SINGLE_USE_REQUIRED = new Set<CodingOperationName>(['APPLY', 'COMMIT']);

/** Scope keys each operation must (and may only) carry. */
const SCOPE_KEYS: Readonly<Record<CodingOperationName, readonly string[]>> = Object.freeze({
  INSPECT: [], PROPOSE: [], GIT_READ: [], APPLY: ['proposalId', 'digest'], TEST: ['proposalId', 'profileId'], COMMIT: ['proposalId', 'digest'],
});
const PROPOSAL_ID = /^prop\.[A-Za-z0-9_-]{16,64}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const PROFILE_ID = /^[a-z0-9][a-z0-9.-]{2,62}$/;
const SCOPE_VALUE: Readonly<Record<string, RegExp>> = Object.freeze({ proposalId: PROPOSAL_ID, digest: DIGEST, profileId: PROFILE_ID });

export type CodingScope = Readonly<Record<string, string>>;
export type CodingDenied =
  | 'OPERATION_INVALID' | 'SCOPE_INVALID' | 'LIFETIME_INVALID' | 'PRINCIPAL_DISABLED' | 'RUN_UNKNOWN' | 'RUN_NOT_OWNED' | 'PROJECT_UNKNOWN' | 'PROJECT_ROOT_INVALID'
  | 'NO_GRANT' | 'GRANT_EXPIRED' | 'GRANT_REVOKED' | 'GRANT_CONSUMED' | 'SCOPE_MISMATCH' | 'AUDIT_UNAVAILABLE';
export type GrantResult = { readonly ok: true; readonly grantId: string; readonly expiresAt: string } | { readonly ok: false; readonly code: CodingDenied };
export type AuthorizeResult = { readonly ok: true; readonly grantId: string; readonly consumed: boolean } | { readonly ok: false; readonly code: CodingDenied };

export interface CodingAuthorityOptions { ledger: SqliteLedger; now?: () => number; }

const b64 = (n: number): string => randomBytes(n).toString('base64url');
const sameCanon = (a: string, b: string): boolean => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);

function scopeValid(op: CodingOperationName, scope: CodingScope): boolean {
  if ((op === 'APPLY' || op === 'GIT_READ' || op === 'COMMIT') && Object.keys(scope).length === 3 && PROPOSAL_ID.test(scope.proposalId ?? '') && DIGEST.test(scope.digest ?? '') && DIGEST.test(scope.reviewKey ?? '')) return true;
  const want = SCOPE_KEYS[op];
  const have = Object.keys(scope);
  if (have.length !== want.length || !want.every((k) => have.includes(k))) return false;
  return want.every((k) => typeof scope[k] === 'string' && SCOPE_VALUE[k].test(scope[k]));
}

export class CodingAuthority {
  private readonly reviewSecret = randomBytes(32);
  private readonly reviewReceipts = new Map<string,{expiresAt:number;reviewKey:string;challenge:string}>();
  private readonly ledger: SqliteLedger;
  private readonly now: () => number;

  constructor(o: CodingAuthorityOptions) {
    this.ledger = o.ledger;
    this.now = o.now ?? Date.now;
  }

  private iso(): string { return new Date(this.now()).toISOString(); }
  private receipt(binding:string){
    const now=this.now();for(const[key,value]of this.reviewReceipts)if(value.expiresAt<=now)this.reviewReceipts.delete(key);
    const existing=this.reviewReceipts.get(binding);if(existing)return existing;
    if(this.reviewReceipts.size>=1024)throw Error('REVIEW_CAPACITY');
    const expiresAt=now+300000,reviewKey=createHash('sha256').update(binding+':'+expiresAt).digest('hex');
    const value={expiresAt,reviewKey,challenge:createHmac('sha256',this.reviewSecret).update(reviewKey).digest('hex')};this.reviewReceipts.set(binding,value);return value;
  }
  commitChallenge(binding: string): string { return this.receipt('COMMIT:'+binding).challenge; }

  /** A short-lived, daemon-incarnation-bound review receipt, not an execution grant. */
  reviewedPatch(i: { principalId: string; origin: string; projectId: string; proposalId: string; digest: string; baseHead: string }) {
    const p = this.ledger.getCodingProposal(i.proposalId), root = this.ledger.getProjectRoot(i.projectId);
    if (!p || p.principalId !== i.principalId || p.projectId !== i.projectId || p.digest !== i.digest || p.baseHead !== i.baseHead || !root || !this.ledger.principalIsEnabled(i.principalId)
      || this.ledger.getRunDetailForPrincipal(i.principalId, p.runId)?.projectId !== i.projectId || !this.ledger.verifyCodingChain().ok) throw Error('REVIEW_SCOPE_INVALID');
    const {expiresAt,reviewKey,challenge}=this.receipt('APPLY:'+JSON.stringify({...i,root}));
    return { projectId: i.projectId, target: root, baseHead: p.baseHead, digest: p.digest, reviewKey, challenge, expiresAt, authorities: ['APPLY', 'GIT_READ'] as const };
  }

  approveReviewedPatch(i: Parameters<CodingAuthority['reviewedPatch']>[0] & { challenge: string }): GrantResult & { gitGrantId?: string; reviewKey?: string } {
    let review;
    try { review = this.reviewedPatch({ principalId: i.principalId, origin: i.origin, projectId: i.projectId, proposalId: i.proposalId, digest: i.digest, baseHead: i.baseHead }); }
    catch { return { ok: false, code: 'SCOPE_MISMATCH' }; }
    const a = Buffer.from(i.challenge, 'hex'), b = Buffer.from(review.challenge, 'hex');
    if (a.length !== b.length || !timingSafeEqual(a, b)) return { ok: false, code: 'SCOPE_MISMATCH' };
    const p = this.ledger.getCodingProposal(i.proposalId)!;
    const common = { principalId: i.principalId, projectId: p.projectId, runId: p.runId, scope: { proposalId: p.proposalId, digest: p.digest, reviewKey: review.reviewKey }, lifetimeMs: Math.min(60_000, review.expiresAt - this.now()) };
    const apply = this.grant({ ...common, operation: 'APPLY' }); if (!apply.ok) return apply;
    const git = this.grant({ ...common, operation: 'GIT_READ' });
    if (!git.ok) { this.revoke(apply.grantId); return git; }
    if (!this.record(p.runId, p.proposalId, 'REVIEWED_PATCH_APPROVED', 'ALLOWED', { origin: i.origin, projectId: p.projectId, reviewKey: review.reviewKey, applyGrant: apply.grantId, gitGrant: git.grantId })) { this.revoke(apply.grantId); this.revoke(git.grantId); return { ok: false, code: 'AUDIT_UNAVAILABLE' }; }
    return { ...apply, gitGrantId: git.grantId, reviewKey: review.reviewKey };
  }

  /** Writes decision evidence; false = the evidence store is unavailable and the caller must deny. */
  private record(runId: string, subjectId: string, event: string, decision: 'ALLOWED' | 'DENIED', detail: Record<string, string | number | boolean | null>, kind: 'GRANT' | 'APPLY' | 'TEST' | 'GIT' | 'COMMIT' | 'PROPOSAL' = 'GRANT'): boolean {
    try { this.ledger.appendCodingEvent({ at: this.iso(), runId, subjectKind: kind, subjectId, event, decision, detail }); return true; } catch { return false; }
  }

  /** Trusted local administration (never reachable from the model or HTTP): issues one scoped grant. */
  grant(i: { principalId: string; projectId: string; runId: string; operation: CodingOperationName; scope?: CodingScope; lifetimeMs: number }): GrantResult {
    const deny = (code: CodingDenied): GrantResult => { this.record(String(i.runId).slice(0, 200), 'cgrant.none', 'GRANT_REFUSED', 'DENIED', { code, operation: String(i.operation).slice(0, 16) }); return { ok: false, code }; };
    if (!CODING_OPERATIONS.includes(i.operation)) return { ok: false, code: 'OPERATION_INVALID' };
    const scope = i.scope ?? {};
    if (!scopeValid(i.operation, scope)) return deny('SCOPE_INVALID');
    if (!Number.isInteger(i.lifetimeMs) || i.lifetimeMs < 1000 || i.lifetimeMs > CODING_MAX_LIFETIME_MS[i.operation]) return deny('LIFETIME_INVALID');
    if (typeof i.runId !== 'string' || i.runId.length < 5 || i.runId.length > 200) return deny('RUN_UNKNOWN');
    const owner = this.ledger.getRunOwnerPrincipalId(i.runId);
    if (!owner) return deny('RUN_UNKNOWN');
    if (owner !== i.principalId) return deny('RUN_NOT_OWNED');
    if (!this.ledger.principalIsEnabled(i.principalId)) return deny('PRINCIPAL_DISABLED');
    if (!this.ledger.getProjectRoot(i.projectId)) return deny('PROJECT_UNKNOWN');
    const grantId = `cgrant.${b64(18)}`;
    const createdAt = this.iso(); const expiresAt = new Date(this.now() + i.lifetimeMs).toISOString();
    // evidence BEFORE the grant exists: a grant is never usable without its issue record
    if (!this.record(i.runId, grantId, 'GRANT_ISSUED', 'ALLOWED', { operation: i.operation, effect: CODING_EFFECT[i.operation], singleUse: SINGLE_USE_REQUIRED.has(i.operation), expiresAt })) return { ok: false, code: 'AUDIT_UNAVAILABLE' };
    this.ledger.insertCodingGrant({ grantId, principalId: i.principalId, projectId: i.projectId, runId: i.runId, operation: i.operation, effectClass: CODING_EFFECT[i.operation], scopeJson: JSON.stringify(scope),
      singleUse: SINGLE_USE_REQUIRED.has(i.operation), createdAtIso: createdAt, expiresAtIso: expiresAt });
    return { ok: true, grantId, expiresAt };
  }

  /**
   * Decides ONE request of ONE operation. `scope` is what the trusted caller is about to act on (proposal id and digest, profile id); it must equal what the grant names.
   * With `consume`, a single-use grant is spent atomically as part of the decision (a replay or a race yields GRANT_CONSUMED for every loser).
   */
  authorize(r: { principalId: string; projectId: string; runId: string; operation: CodingOperationName; scope?: CodingScope; consume?: boolean }): AuthorizeResult {
    const subject = `req.${r.operation}`;
    const refuse = (code: CodingDenied, grantId?: string): AuthorizeResult => {
      this.record(String(r.runId).slice(0, 200), grantId ?? subject, 'AUTHORIZE', 'DENIED', { code, operation: String(r.operation).slice(0, 16) });
      return { ok: false, code };
    };
    if (!CODING_OPERATIONS.includes(r.operation)) return { ok: false, code: 'OPERATION_INVALID' };
    const requested = r.scope ?? {};
    if (!scopeValid(r.operation, requested)) return refuse('SCOPE_INVALID');
    if (!this.ledger.principalIsEnabled(r.principalId)) return refuse('PRINCIPAL_DISABLED');
    const owner = this.ledger.getRunOwnerPrincipalId(r.runId);
    if (!owner) return refuse('RUN_UNKNOWN');
    if (owner !== r.principalId) return refuse('RUN_NOT_OWNED');
    const root = this.ledger.getProjectRoot(r.projectId);
    if (!root) return refuse('PROJECT_UNKNOWN');
    try { if (!existsSync(root) || !sameCanon(realpathSync.native(root), root)) return refuse('PROJECT_ROOT_INVALID'); } catch { return refuse('PROJECT_ROOT_INVALID'); }
    const nowMs = this.now();
    const all = this.ledger.findCodingGrants(r.principalId, r.projectId, r.runId, r.operation);
    if (all.length === 0) return refuse('NO_GRANT');
    // choose the first grant that fully admits; otherwise report the most specific reason among the candidates
    let reason: CodingDenied = 'SCOPE_MISMATCH';
    let spent: CodingGrantRow | undefined;
    for (const g of all) {
      if (g.revokedAt !== null) { reason = 'GRANT_REVOKED'; continue; }
      if (Date.parse(g.expiresAt) <= nowMs) { reason = 'GRANT_EXPIRED'; continue; }
      if (g.consumedAt !== null) { reason = 'GRANT_CONSUMED'; continue; }
      let gs: Record<string, string>;
      try { gs = JSON.parse(g.scopeJson) as Record<string, string>; } catch { continue; }
      if (g.effectClass !== CODING_EFFECT[r.operation] || Object.keys(gs).length !== Object.keys(requested).length || !Object.keys(requested).every((k) => gs[k] === requested[k])) { reason = 'SCOPE_MISMATCH'; continue; }
      spent = g; break;
    }
    if (!spent) return refuse(reason, all[all.length - 1].grantId);
    let consumed = false;
    if (r.consume === true || spent.singleUse) {
      // single-use grants are ALWAYS spent by the decision that uses them
      if (!this.ledger.consumeCodingGrant(spent.grantId, this.iso())) return refuse('GRANT_CONSUMED', spent.grantId);
      consumed = true;
    }
    if (!this.record(r.runId, spent.grantId, 'AUTHORIZE', 'ALLOWED', { operation: r.operation, consumed })) return { ok: false, code: 'AUDIT_UNAVAILABLE' };
    return { ok: true, grantId: spent.grantId, consumed };
  }

  revoke(grantId: string): boolean {
    const g = this.ledger.getCodingGrant(grantId);
    if (!g) return false;
    const ok = this.ledger.revokeCodingGrant(grantId, this.iso());
    if (ok) this.record(g.runId, grantId, 'GRANT_REVOKED', 'ALLOWED', { operation: g.operation });
    return ok;
  }

  /** Revokes every unrevoked coding grant of a run (run cancelled, daemon shutdown, project removed). */
  revokeRun(runId: string): number {
    const n = this.ledger.revokeCodingGrantsForRun(runId, this.iso());
    if (n > 0) this.record(runId, `run.${runId}`.slice(0, 200), 'RUN_GRANTS_REVOKED', 'ALLOWED', { count: n });
    return n;
  }
}
