import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { join, relative, isAbsolute, sep } from 'node:path';
import { sha256Hex, type CodingEventRow, type CodingProposalRow, type CodingResultRow, type SqliteLedger } from '../storage/sqliteLedger.js';
import type { CodingAuthority, CodingDenied } from '../projects/codingAuthority.js';
import { revalidateStored, hydrateStored, type CpProposal } from '../context/changeProposal.js';
import type { GitEvidence, GitEvidenceService } from '../context/gitEvidence.js';
import { assessProjectReadAudit, walkProjectPath, readProjectFileWhole, PR_LIMITS } from '../context/projectReadService.js';
import { applyProposal, recoverJournal, persistenceFailure, type ApplyFaults } from './changeApplier.js';
import { prepareRestrictedAccess, type TestExecutor } from '../runtime/testExecution.js';
import type { ExecutionTelemetry } from '../storage/executionTelemetry.js';
import { assertValidLifecycleTransition } from '@my-centcom/contracts';
import { isTrustedProposalRun, type TrustedCliConsent } from '../projects/trustedCliConsent.js';

/**
 * C05 CODING WORKFLOW (SW-080). The single trusted orchestration of:
 *   ingest proposal -> approve -> apply -> test -> verify Git evidence -> (separately authorized) commit -> immutable verified result.
 *
 * It owns no storage (C09 ledger tables), no authorization rules (C03 CodingAuthority), no process creation (C06 test executor), no Git commands (C07 git evidence) and no file
 * mechanics (the applier). It composes them and enforces the ORDER: every step names the exact lifecycle state it needs, consumes the matching authority, and writes durable evidence.
 *
 * The model's role ends at a proposal. Nothing here believes the model: proposals are re-validated against the live project, applied only by this service after a person's approval
 * of the exact digest, tested only through a reviewed profile, and judged only from independently observed Git state and the test runner's own summary.
 *
 * The original project is never modified: every change is applied to a run workspace (a clone) and the verified result is a commit THERE. Promoting that commit into the original
 * project is a further, separately authorized capability that this task deliberately does not implement.
 */

export interface CodingWorkflowDeps {
  ledger: SqliteLedger;
  authority: CodingAuthority;
  trustedCliConsent?: TrustedCliConsent;
  git: GitEvidenceService;
  tests: TestExecutor;
  telemetry?: ExecutionTelemetry;
  /** Run workspaces (clones) live under this task-owned directory. */
  workspacesRoot: string;
  /** Apply journals and backups: daemon-private, never inside a workspace. */
  journalsRoot: string;
  /** Per-test-run TEMP directories (the only location the test identity can write). */
  testTempRoot: string;
  /** Explicit offline-only exception for synthetic repositories under a reviewed scratch root. Production has no test authority until per-run filesystem isolation is verified. */
  offlineDisposableProjectsRoot?: string;
  offlineDisposableRunAllowed?: (runId: string) => boolean;
  /** Grants the restricted identity its access. Default: read-only workspace + one writable TEMP (icacls). Tests may inject a stub for platforms without it. */
  prepareAccess?: (i: { workspaceRoot: string; tempDir: string }) => void;
  now?: () => number;
}

export type Step<T = object> = ({ readonly ok: true } & T) | { readonly ok: false; readonly code: string; readonly detail?: string };
export interface IngestItem { readonly file: string; readonly ok: boolean; readonly proposalId?: string; readonly digest?: string; readonly code?: string }
const b64 = (n: number): string => randomBytes(n).toString('base64url');
const sha = (s: string): string => createHash('sha256').update(s).digest('hex');
const ENVELOPE = /^cap\.[A-Za-z0-9_-]{16,64}\.[a-f0-9]{16}\.proposal\.json$/;

export interface ApprovalView {
  readonly executionMode: 'STRICT_ISOLATED' | 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY';
  readonly testExecutionAvailable: boolean;
  readonly diff: string; readonly target: string; readonly preimagesValid: boolean;
  readonly proposalId: string; readonly runId: string; readonly digest: string; readonly baseHead: string; readonly status: string; readonly summary: string;
  readonly effect: unknown; readonly operations: readonly { op: string; path: string; to?: string; preimageSha256?: string; contentSha256?: string; contentBytes: number; content?: string }[];
}

export class CodingWorkflowService {
  get trustedCliConsent(): TrustedCliConsent | undefined { return this.d.trustedCliConsent; }
  async close(): Promise<void> { await this.d.tests.close(); }
  private readonly d: CodingWorkflowDeps;
  private readonly now: () => number;
  constructor(d: CodingWorkflowDeps) { this.d = d; this.now = d.now ?? Date.now; }

  private iso(): string { return new Date(this.now()).toISOString(); }
  private ev(p: CodingProposalRow, kind: 'PROPOSAL' | 'APPLY' | 'TEST' | 'GIT' | 'COMMIT', event: string, decision: 'ALLOWED' | 'DENIED', detail: Record<string, string | number | boolean | null>): void {
    this.d.ledger.appendCodingEvent({ at: this.iso(), runId: p.runId, subjectKind: kind, subjectId: p.proposalId, event, decision, detail });
  }
  private own(principalId: string, proposalId: string): CodingProposalRow | undefined {
    const p = this.d.ledger.getCodingProposal(proposalId);
    return p && p.principalId === principalId && this.d.ledger.getRunOwnerPrincipalId(p.runId) === principalId ? p : undefined;
  }
  private proposalOf(p: CodingProposalRow): CpProposal { return hydrateStored(p.canonicalJson); }
  private paths(proposalId: string): { ws: string; journal: string } { return { ws: join(this.d.workspacesRoot, proposalId, 'ws'), journal: join(this.d.journalsRoot, proposalId) }; }
  private liveRoot(projectId: string): string | undefined { return this.d.ledger.getProjectRoot(projectId); }
  private lastEvent(proposalId: string, kind: string, event: string): CodingEventRow | undefined {
    return this.d.ledger.readCodingEvents({ subjectId: proposalId }).filter((e) => e.subjectKind === kind && e.event === event).pop();
  }
  private deny(code: CodingDenied | string, detail?: string): { ok: false; code: string; detail?: string } { return { ok: false, code, ...(detail ? { detail } : {}) }; }
  private sealed(principalId: string, proposalId: string): boolean { return this.d.ledger.hasCodingResult(principalId, proposalId); }
  private testBoundaryAllows(p: CodingProposalRow): boolean {
    const scope = this.d.offlineDisposableProjectsRoot, project = this.liveRoot(p.projectId);
    if (!scope || !project || this.d.offlineDisposableRunAllowed?.(p.runId) !== true) return false;
    try { const r = relative(realpathSync.native(scope), realpathSync.native(project)); return r !== '' && r !== '..' && !r.startsWith('..' + sep) && !isAbsolute(r); } catch { return false; }
  }

  // ---- 1. ingest -------------------------------------------------------------------------------------------------------------------------------
  /**
   * Imports the proposals the MCP adapter recorded for a run. Each envelope is UNTRUSTED data: it must be named by the fixed pattern, belong to this run and project, be bound by an
   * ALLOWED propose_change record in the intact audit chain with the same digest, and re-validate against the LIVE project (which must be clean at its recorded HEAD).
   */
  ingestProposals(i: { principalId: string; projectId: string; runId: string; proposalsDir: string; capabilityId: string; auditText: string }): Step<{ items: readonly IngestItem[] }> {
    const auth = this.d.authority.authorize({ principalId: i.principalId, projectId: i.projectId, runId: i.runId, operation: 'PROPOSE' });
    if (!auth.ok) return this.deny(auth.code);
    const audit = assessProjectReadAudit({ auditText: i.auditText, capabilityId: i.capabilityId });
    if (!audit.chainIntact) return this.deny('AUDIT_UNTRUSTED');
    const audited = new Set<string>();
    for (const line of i.auditText.split('\n')) {
      if (!line) continue;
      try { const r = JSON.parse(line) as Record<string, unknown>; if (r.event === 'TOOL_CALL' && r.tool === 'propose_change' && r.decision === 'ALLOWED' && typeof r.returnedSha256 === 'string') audited.add(r.returnedSha256); } catch { return this.deny('AUDIT_UNTRUSTED'); }
    }
    const root = this.liveRoot(i.projectId);
    if (!root) return this.deny('PROJECT_UNKNOWN');
    const items: IngestItem[] = [];
    const files = existsSync(i.proposalsDir) ? readdirSync(i.proposalsDir).filter((f) => f.startsWith(i.capabilityId + '.')).sort().slice(0, 10) : [];
    for (const file of files) {
      const refuse = (code: string): void => { items.push({ file, ok: false, code }); this.d.ledger.appendCodingEvent({ at: this.iso(), runId: i.runId, subjectKind: 'PROPOSAL', subjectId: 'prop.none', event: 'INGEST_REFUSED', decision: 'DENIED', detail: { code, file: file.slice(0, 80) } }); };
      if (!ENVELOPE.test(file)) { refuse('ENVELOPE_NAME_INVALID'); continue; }
      let env: Record<string, unknown>;
      try { const full = join(i.proposalsDir, file); if (statSync(full).size > 600_000) { refuse('ENVELOPE_TOO_LARGE'); continue; } env = JSON.parse(readFileSync(full, 'utf8')) as Record<string, unknown>; } catch { refuse('ENVELOPE_UNREADABLE'); continue; }
      if (env.schema !== 'my-centcom.proposal-envelope/1' || env.runId !== i.runId || env.projectId !== i.projectId || env.capabilityId !== i.capabilityId || typeof env.canonicalJson !== 'string' || typeof env.digest !== 'string' || sha(env.canonicalJson) !== env.digest) { refuse('ENVELOPE_INVALID'); continue; }
      if (!audited.has(env.digest)) { refuse('NOT_IN_AUDIT'); continue; }
      const st = this.d.git.statusOf(root); if (!st.ok || st.entries.length > 0) { refuse('PROJECT_NOT_CLEAN'); continue; }
      const head = this.d.git.headOf(root); if (!head) { refuse('HEAD_UNKNOWN'); continue; }
      const v = revalidateStored(env.canonicalJson, { root });
      if (!v.ok) { refuse(String(v.code)); continue; }
      const proposalId = `prop.${b64(18)}`;
      const ins = this.d.ledger.insertCodingProposal({ proposalId, runId: i.runId, projectId: i.projectId, principalId: i.principalId, digest: v.digest, baseHead: head, canonicalJson: v.canonicalJson, effectJson: JSON.stringify(v.effect), createdAtIso: this.iso() });
      if (ins === 'DUPLICATE') { refuse('DUPLICATE_PROPOSAL'); continue; }
      this.d.ledger.appendCodingEvent({ at: this.iso(), runId: i.runId, subjectKind: 'PROPOSAL', subjectId: proposalId, event: 'PROPOSAL_INGESTED', decision: 'ALLOWED', detail: { operations: v.effect.operations, destructive: v.effect.destructive, baseHead: head.slice(0, 12) } });
      items.push({ file, ok: true, proposalId, digest: v.digest });
    }
    return { ok: true, items };
  }

  // ---- 2. approval -----------------------------------------------------------------------------------------------------------------------------
  /** The exact content a person reviews. Everything is derived from the stored canonical proposal, never from the model's description. */
  describeForApproval(principalId: string, proposalId: string): ApprovalView | undefined {
    const p = this.own(principalId, proposalId); if (!p) return undefined;
    const prop = this.proposalOf(p);
    const root = this.liveRoot(p.projectId);
    let valid = root !== undefined && revalidateStored(p.canonicalJson, { root }).ok;
    const diff = valid ? prop.operations.map((o) => {
      let before = '';
      if (o.op !== 'create') {
        const segs = o.path.split('/'); const node = walkProjectPath(root!, segs, 'file');
        const file = node.ok ? readProjectFileWhole(node.value, root!, segs, PR_LIMITS.maxFileBytes) : undefined;
        if (!file?.ok || sha(file.value.bytes.toString('utf8')) !== o.preimageSha256) { valid = false; return 'Preimage changed during review.'; }
        before = file.value.bytes.toString('utf8');
      }
      const after = o.op === 'delete' ? '' : o.op === 'rename' ? before : o.content ?? '';
      const lines = (s: string): string[] => s === '' ? [] : s.replace(/\n$/, '').split('\n');
      return [`--- ${o.op === 'create' ? '/dev/null' : 'a/' + o.path}`, `+++ ${o.op === 'delete' ? '/dev/null' : 'b/' + (o.to ?? o.path)}`, `@@ -1,${lines(before).length} +1,${lines(after).length} @@`, ...lines(before).map((s) => '-' + s), ...lines(after).map((s) => '+' + s)].join('\n');
    }).join('\n') : 'Preimages changed; this proposal cannot be applied.';
    return { executionMode: isTrustedProposalRun(this.d.ledger, p.runId) ? 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY' : 'STRICT_ISOLATED', testExecutionAvailable: !isTrustedProposalRun(this.d.ledger, p.runId) && this.testBoundaryAllows(p), diff, target: this.paths(p.proposalId).ws, preimagesValid: valid, proposalId: p.proposalId, runId: p.runId, digest: p.digest, baseHead: p.baseHead, status: this.copyProposal(principalId, proposalId) ? 'PROPOSAL_ONLY_UNVERIFIED' : p.status, summary: prop.summary, effect: JSON.parse(p.effectJson),
      operations: prop.operations.map((o) => ({ op: o.op, path: o.path, ...(o.to ? { to: o.to } : {}), ...(o.preimageSha256 ? { preimageSha256: o.preimageSha256 } : {}), ...(o.contentSha256 ? { contentSha256: o.contentSha256 } : {}), contentBytes: o.contentBytes, ...(o.content !== undefined ? { content: o.content } : {}) })) };
  }

  /** ONE approval of ONE exact digest. Approval authorizes APPLY only; TEST, GIT_READ and COMMIT each require their own trusted action. */
  approve(i: { principalId: string; proposalId: string; shownDigest: string }): Step<{ grants: { apply: string } }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (this.sealed(i.principalId, i.proposalId)) return this.deny('RESULT_SEALED');
    if (p.status !== 'SUBMITTED') return this.deny('NOT_PENDING', p.status);
    if (i.shownDigest !== p.digest) { this.ev(p, 'PROPOSAL', 'APPROVAL_REFUSED', 'DENIED', { code: 'DIGEST_MISMATCH' }); return this.deny('DIGEST_MISMATCH'); }
    const liveAuthority = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'PROPOSE' });
    if (!liveAuthority.ok) return this.deny(liveAuthority.code);
    const base = { principalId: i.principalId, projectId: p.projectId, runId: p.runId };
    const apply = this.d.authority.grant({ ...base, operation: 'APPLY', scope: { proposalId: p.proposalId, digest: p.digest }, lifetimeMs: 10 * 60_000 });
    const made = [apply];
    if (!made.every((g) => g.ok)) { for (const g of made) if (g.ok) this.d.authority.revoke(g.grantId); return this.deny('GRANT_FAILED'); }
    if (!this.d.ledger.transitionCodingProposal(p.proposalId, ['SUBMITTED'], 'APPROVED', this.iso())) { for (const g of made) if (g.ok) this.d.authority.revoke(g.grantId); return this.deny('NOT_PENDING', 'concurrent'); }
    this.ev(p, 'PROPOSAL', 'APPROVED', 'ALLOWED', { digest12: p.digest.slice(0, 12), effect: 'APPLY_ONLY' });
    return { ok: true, grants: { apply: (apply as { grantId: string }).grantId } };
  }

  /** A separate deliberate action authorizes one fixed reviewed profile after apply. */
  authorizeTest(i: { principalId: string; proposalId: string; profileId: string }): Step<{ grantId: string }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (p.status !== 'APPLIED') return this.deny('NOT_APPLIED', p.status);
    if (!this.testBoundaryAllows(p)) { this.ev(p, 'TEST', 'TEST_BOUNDARY_UNVERIFIED', 'DENIED', {}); return this.deny('TEST_BOUNDARY_UNVERIFIED'); }
    const current = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'PROPOSE' });
    if (!current.ok) return this.deny(current.code);
    if (this.sealed(i.principalId, p.proposalId)) return this.deny('RESULT_SEALED');
    const g = this.d.authority.grant({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'TEST', scope: { proposalId: p.proposalId, profileId: i.profileId }, lifetimeMs: 15 * 60_000 });
    return g.ok ? { ok: true, grantId: g.grantId } : this.deny(g.code);
  }

  /** Git evidence is separately authorized and read only. */
  authorizeGitRead(i: { principalId: string; proposalId: string }): Step<{ grantId: string }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (p.status !== 'APPLIED' && p.status !== 'COMMITTED') return this.deny('NOT_APPLIED', p.status);
    const current = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'PROPOSE' });
    if (!current.ok) return this.deny(current.code);
    const g = this.d.authority.grant({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'GIT_READ', lifetimeMs: 15 * 60_000 });
    return g.ok ? { ok: true, grantId: g.grantId } : this.deny(g.code);
  }

  reject(principalId: string, proposalId: string): Step {
    const p = this.own(principalId, proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (this.sealed(principalId, proposalId)) return this.deny('RESULT_SEALED');
    if (!this.d.ledger.transitionCodingProposal(p.proposalId, ['SUBMITTED', 'APPROVED'], 'REJECTED', this.iso())) return this.deny('NOT_PENDING', p.status);
    this.d.authority.revokeRun(p.runId); this.ev(p, 'PROPOSAL', 'REJECTED', 'ALLOWED', {});
    return { ok: true };
  }

  // ---- 3. apply --------------------------------------------------------------------------------------------------------------------------------
  apply(i: { principalId: string; proposalId: string; faults?: ApplyFaults }): Step<{ state: string; changed: readonly { path: string; sha256: string | null }[] }> | { ok: false; code: string; state: string; unrestored: readonly string[]; detail?: string } {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (this.sealed(i.principalId, i.proposalId)) return this.deny('RESULT_SEALED');
    if (p.status !== 'APPROVED') return this.deny('NOT_APPROVED', p.status);
    const auth = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'APPLY', scope: { proposalId: p.proposalId, digest: p.digest } }); // single use: spent here
    if (!auth.ok) { this.ev(p, 'APPLY', 'APPLY_REFUSED', 'DENIED', { code: auth.code }); return this.deny(auth.code); }
    if (!this.d.ledger.transitionCodingProposal(p.proposalId, ['APPROVED'], 'APPLYING', this.iso())) return this.deny('DUPLICATE_DISPATCH');
    const stale = (code: string, detail: string): { ok: false; code: string; detail: string } => { this.d.ledger.transitionCodingProposal(p.proposalId, ['APPLYING'], 'REJECTED', this.iso()); this.ev(p, 'APPLY', 'APPLY_REFUSED', 'DENIED', { code }); return { ok: false, code, detail }; };
    const root = this.liveRoot(p.projectId); if (!root) return stale('PROJECT_UNKNOWN', 'project');
    const live = this.d.git.statusOf(root); if (!live.ok || live.entries.length > 0) return stale('PROJECT_CHANGED', 'the project is no longer clean');
    if (this.d.git.headOf(root) !== p.baseHead) return stale('PROJECT_CHANGED', 'HEAD moved since the proposal');
    const rv = revalidateStored(p.canonicalJson, { root }); if (!rv.ok || rv.digest !== p.digest) return stale(rv.ok ? 'PROPOSAL_ALTERED' : String(rv.code), 'revalidation against the live project failed');
    const { ws, journal } = this.paths(p.proposalId);
    mkdirSync(join(this.d.workspacesRoot, p.proposalId), { recursive: true });
    const w = this.d.git.createWorkspace(root, ws);
    if (!w.ok) { this.d.ledger.transitionCodingProposal(p.proposalId, ['APPLYING'], 'APPLY_UNCERTAIN', this.iso()); this.ev(p, 'APPLY', 'WORKSPACE_FAILED', 'DENIED', { code: w.code }); return this.deny('WORKSPACE_FAILED', w.code); }
    this.ev(p, 'APPLY', 'APPLY_STARTED', 'ALLOWED', { workspace: 'run-scoped clone', head: w.head.slice(0, 12) });
    let r;
    try { r = applyProposal({ workspaceRoot: realpathSync.native(ws), journalDir: journal, proposalId: p.proposalId, proposalDigest: p.digest, proposal: this.proposalOf(p), ...(i.faults ? { faults: i.faults } : {}) }); }
    catch (e) { this.d.ledger.transitionCodingProposal(p.proposalId, ['APPLYING'], 'APPLY_UNCERTAIN', this.iso()); this.ev(p, 'APPLY', 'APPLY_UNCERTAIN', 'DENIED', { error: String((e as Error).message).slice(0, 100) }); throw e; }
    if (r.ok) { this.d.ledger.transitionCodingProposal(p.proposalId, ['APPLYING'], 'APPLIED', this.iso()); this.ev(p, 'APPLY', 'APPLIED', 'ALLOWED', { files: r.changed.length, changes: JSON.stringify(r.changed) }); return { ok: true, state: 'APPLIED', changed: r.changed }; }
    const next = r.state === 'ROLLED_BACK' ? 'ROLLED_BACK' : r.state === 'ROLLBACK_INCOMPLETE' ? 'ROLLBACK_INCOMPLETE' : 'REJECTED';
    this.d.ledger.transitionCodingProposal(p.proposalId, ['APPLYING'], next, this.iso());
    this.ev(p, 'APPLY', next, 'DENIED', { code: r.code, unrestored: r.unrestored.length });
    return { ok: false, code: r.code, state: r.state, unrestored: r.unrestored, detail: r.detail };
  }

  // ---- 4. controlled test execution ------------------------------------------------------------------------------------------------------------
  async test(i: { principalId: string; proposalId: string; profileId: string; expectedMinTests: number }): Promise<Step<{ passed: boolean; reasons: readonly string[]; summary: unknown; treeSha256: string; testRunId: string }>> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (p.status !== 'APPLIED') return this.deny('NOT_APPLIED', p.status);
    if (!this.testBoundaryAllows(p)) { this.ev(p, 'TEST', 'TEST_BOUNDARY_UNVERIFIED', 'DENIED', {}); return this.deny('TEST_BOUNDARY_UNVERIFIED'); }
    if (this.sealed(i.principalId, p.proposalId)) return this.deny('RESULT_SEALED');
    const auth = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'TEST', scope: { proposalId: p.proposalId, profileId: i.profileId } });
    if (!auth.ok) { this.ev(p, 'TEST', 'TEST_REFUSED', 'DENIED', { code: auth.code }); return this.deny(auth.code); }
    const { ws } = this.paths(p.proposalId); const root = realpathSync.native(ws);
    // the tests may only ever run against exactly the approved bytes
    const pre = this.d.git.observe(root, p.baseHead, this.proposalOf(p));
    if (!pre.ok || !pre.evidence.match) { this.ev(p, 'TEST', 'TEST_REFUSED', 'DENIED', { code: 'WORKSPACE_DIVERGED' }); return this.deny('WORKSPACE_DIVERGED'); }
    const testRunId = `run.test.${b64(12)}`;
    const tempDir = join(this.d.testTempRoot, testRunId); mkdirSync(tempDir, { recursive: true });
    (this.d.prepareAccess ?? prepareRestrictedAccess)({ workspaceRoot: root, tempDir });
    let handle: ReturnType<ExecutionTelemetry['begin']> | undefined;
    if (this.d.telemetry) {
      this.d.ledger.reserveIntent({ runId: testRunId, principalId: i.principalId, requestId: 'req.' + testRunId, idempotencyKey: 'idem.' + testRunId, fingerprint: sha(testRunId), projectId: p.projectId, pluginId: 'plugin.coding', operationId: 'op.test',
        promptText: 'coding test of ' + p.proposalId, states: [{ state: 'CREATED', reason: 'CODING_TEST' }, { state: 'RUNNING', reason: 'CODING_TEST' }], nowIso: this.iso() });
      handle = this.d.telemetry.begin({ runId: testRunId, driver: 'coding.test', outputProfile: null, pluginId: 'plugin.coding', operationId: 'op.test', executableSha256: await this.d.tests.executableSha256(), manifestFingerprint: sha(i.profileId),
        config: { profile: i.profileId, identity: this.d.tests.executionIdentity ?? 'RESTRICTED_LOW_INTEGRITY', workspace: 'run-scoped clone, read-only', temp: 'task-owned' }, prompt: '' });
    }
    const res = await this.d.tests.run({ runId: testRunId, profileId: i.profileId, workspaceRoot: root, tempDir, expectedMinTests: i.expectedMinTests, ...(handle ? { observer: handle.observer } : {}) });
    const finishTestLifecycle = (passed: boolean): void => {
      if (!handle) return;
      this.d.ledger.applyDecision(i.principalId, testRunId, undefined, this.iso(), (run) => {
        const state = passed ? 'COMPLETED' : 'FAILED';
        assertValidLifecycleTransition(run.lifecycleState, state);
        return { kind: 'APPLY', states: [{ state, reason: 'CODING_TEST_FINISHED' }] };
      });
    };
    if ('refused' in res) {
      finishTestLifecycle(false);
      handle?.finish({ lifecycleState: 'FAILED', observed: { kind: 'NOT_LAUNCHED', code: res.refused } });
      this.ev(p, 'TEST', 'TEST_REFUSED', 'DENIED', { code: res.refused }); return this.deny('TEST_NOT_RUN', res.refused);
    }
    handle?.finish({ lifecycleState: res.passed ? 'COMPLETED' : 'FAILED', observed: { kind: 'FINISHED', processOutcome: res.outcome, processLaunched: true, exitCode: res.exitCode, treeTerminated: res.treeTerminated, childTokenVerified: res.identity === 'RESTRICTED_LOW_INTEGRITY', stdinStatus: null, hasFinalMessage: true, unparsedLines: 0 } });
    const post = this.d.git.observe(root, p.baseHead, this.proposalOf(p));
    const unchanged = post.ok && post.evidence.treeSha256 === pre.evidence.treeSha256 && post.evidence.match;
    const passed = res.passed && unchanged;
    finishTestLifecycle(passed);
    const reasons = unchanged ? res.reasons : [...res.reasons, 'WORKSPACE_CHANGED_DURING_TEST'];
    this.ev(p, 'TEST', 'TEST_FINISHED', passed ? 'ALLOWED' : 'DENIED', { passed, profile: i.profileId, testRunId, identity: res.identity, outcome: res.outcome, exit: res.exitCode, tests: res.summary?.tests ?? -1, pass: res.summary?.pass ?? -1, fail: res.summary?.fail ?? -1, tree: pre.evidence.treeSha256, reasons: reasons.join(',').slice(0, 200) });
    return { ok: true, passed, reasons, summary: res.summary, treeSha256: pre.evidence.treeSha256, testRunId };
  }

  // ---- 5. independent Git verification ---------------------------------------------------------------------------------------------------------
  verify(i: { principalId: string; proposalId: string }): Step<{ evidence: GitEvidence }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (p.status !== 'APPLIED' && p.status !== 'COMMITTED') return this.deny('NOT_APPLIED', p.status);
    const auth = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'GIT_READ' });
    if (!auth.ok) return this.deny(auth.code);
    const o = this.d.git.observe(realpathSync.native(this.paths(p.proposalId).ws), p.baseHead, this.proposalOf(p));
    if (!o.ok) return this.deny(o.code);
    this.ev(p, 'GIT', 'GIT_VERIFIED', o.evidence.match ? 'ALLOWED' : 'DENIED', { match: o.evidence.match, head: o.evidence.headNow, headUnchanged: o.evidence.headUnchanged, unexpected: o.evidence.unexpected.length, missing: o.evidence.missing.length, mismatched: o.evidence.mismatched.length, tree: o.evidence.treeSha256, diff: o.evidence.diffSha256, changes: JSON.stringify(o.evidence.changes) });
    return { ok: true, evidence: o.evidence };
  }

  // ---- 6. commit (its own explicit authorization) ----------------------------------------------------------------------------------------------
  /** The explicit act of a person: authorizes ONE commit of this exact proposal. Without it, commit() cannot run, whatever a model asked for. */
  authorizeCommit(i: { principalId: string; proposalId: string }): Step<{ grantId: string }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (p.status !== 'APPLIED') return this.deny('NOT_APPLIED', p.status);
    const current = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'PROPOSE' });
    if (!current.ok) return this.deny(current.code);
    if (this.sealed(i.principalId, p.proposalId)) return this.deny('RESULT_SEALED');
    const g = this.d.authority.grant({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'COMMIT', scope: { proposalId: p.proposalId, digest: p.digest }, lifetimeMs: 10 * 60_000 });
    return g.ok ? { ok: true, grantId: g.grantId } : this.deny(g.code);
  }

  commit(i: { principalId: string; proposalId: string }): Step<{ commit: string; parent: string; files: readonly string[] }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    if (this.sealed(i.principalId, i.proposalId)) return this.deny('RESULT_SEALED');
    if (p.status !== 'APPLIED') return this.deny('NOT_APPLIED', p.status);
    const auth = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'COMMIT', scope: { proposalId: p.proposalId, digest: p.digest } }); // single use: spent here
    if (!auth.ok) { this.ev(p, 'COMMIT', 'COMMIT_REFUSED', 'DENIED', { code: auth.code }); return this.deny(auth.code); }
    const root = realpathSync.native(this.paths(p.proposalId).ws);
    const test = this.lastEvent(p.proposalId, 'TEST', 'TEST_FINISHED'); const t = test ? JSON.parse(test.detailJson) as { passed?: boolean; tree?: string } : undefined;
    const now = this.d.git.observe(root, p.baseHead, this.proposalOf(p));
    // the commit needs: tests that PASSED, on exactly the bytes that are about to be committed, and Git evidence that equals the approved proposal
    const why = !t || t.passed !== true ? 'NO_PASSING_TEST' : !now.ok || !now.evidence.match ? 'GIT_EVIDENCE_MISMATCH' : t.tree !== now.evidence.treeSha256 ? 'TESTED_BYTES_DIFFER' : undefined;
    if (why) { this.ev(p, 'COMMIT', 'COMMIT_REFUSED', 'DENIED', { code: why }); return this.deny(why); }
    const paths = [...new Set(this.proposalOf(p).operations.flatMap((o) => (o.to ? [o.path, o.to] : [o.path])))];
    const msg = `sw-080 verified change ${p.proposalId}\n\n${this.proposalOf(p).summary.replace(/[^\x20-\x7e]/g, '?')}\n\nproposal-digest: ${p.digest}\nbase-head: ${p.baseHead}\n`;
    const c = this.d.git.commit({ root, baseHead: p.baseHead, paths, message: msg });
    if (!c.ok) { this.ev(p, 'COMMIT', 'COMMIT_FAILED', 'DENIED', { code: c.code }); return this.deny('COMMIT_FAILED', c.code); }
    const expectedFiles = [...paths].sort();
    if (JSON.stringify(c.files) !== JSON.stringify(expectedFiles)) { this.ev(p, 'COMMIT', 'COMMIT_FILES_DIFFER', 'DENIED', { commit: c.commit.slice(0, 12) }); return this.deny('COMMIT_FILES_DIFFER'); }
    this.d.ledger.transitionCodingProposal(p.proposalId, ['APPLIED'], 'COMMITTED', this.iso());
    this.ev(p, 'COMMIT', 'COMMITTED', 'ALLOWED', { commit: c.commit, parent: c.parent });
    return { ok: true, commit: c.commit, parent: c.parent, files: c.files };
  }

  // ---- 7. immutable verified result (Copy Result) ----------------------------------------------------------------------------------------------
  /** Builds the raw summary ONLY from trusted records and stores it once. No sentence in it comes from the model. */
  finalize(i: { principalId: string; proposalId: string }): Step<{ result: CodingResultRow }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (isTrustedProposalRun(this.d.ledger, p.runId)) return this.deny('PROPOSAL_ONLY_MODE');
    const stored = this.copyResult(i.principalId, i.proposalId); if (stored) return { ok: true, result: stored };
    if (this.sealed(i.principalId, i.proposalId)) return this.deny('RESULT_SEALED_OR_CORRUPT');
    if (p.status !== 'APPLIED' && p.status !== 'COMMITTED') return this.deny('NOT_APPLIED', p.status);
    if (this.d.ledger.readCodingActions(p.proposalId).some((a) => a.action !== 'finalize' && a.result === null)) return this.deny('ACTION_UNCERTAIN');
    const run = this.d.ledger.getRunDetailForPrincipal(i.principalId, p.runId);
    const evs = this.d.ledger.readCodingEvents({ subjectId: p.proposalId });
    const last = (kind: string, event: string): Record<string, unknown> | undefined => { const e = evs.filter((x) => x.subjectKind === kind && x.event === event).pop(); return e ? { seq: e.seq, ...(JSON.parse(e.detailJson) as object) } : undefined; };
    const t = last('TEST', 'TEST_FINISHED'); const gv = last('GIT', 'GIT_VERIFIED'); const cm = last('COMMIT', 'COMMITTED'); const ap = last('APPLY', 'APPLIED');
    if (!t || !gv) return this.deny('VERIFICATION_INCOMPLETE');
    const verdict = t.passed === true && gv.match === true && t.tree === gv.tree ? 'PASS_VERIFIED_CHANGE' : 'FAIL_VERIFICATION';
    const capture = this.d.ledger.getCaptureByRun(i.principalId, p.runId);
    const prop = this.proposalOf(p);
    const lines = [
      'my-centcom verified coding result', `verdict: ${verdict}`, `status: ${p.status}`, `run: ${p.runId}`, `coding operation: ${run?.pluginId ?? 'unknown'}/${run?.operationId ?? 'unknown'}`, `instruction capture: ${capture?.captureId ?? 'direct test input'}`, `instruction fingerprint: ${run?.fingerprint ?? 'unknown'}`, `proposal: ${p.proposalId}`, `proposal digest: ${p.digest}`, `base head: ${p.baseHead}`,
      `summary (from the approved proposal): ${prop.summary}`, 'changes:', ...prop.operations.map((o) => `  ${o.op} ${o.path}${o.to ? ' -> ' + o.to : ''}${o.contentSha256 ? ' sha256=' + o.contentSha256 : ''}`),
      `applied: ${ap ? 'yes (event ' + ap.seq + ')' : 'no'}`,
      `actual modified files (trusted applier): ${ap?.changes ?? 'not recorded'}`,
      `independent Git changes: ${gv.changes ?? 'not recorded'}; observed HEAD=${gv.head ?? 'unknown'}`,
      `tests: ${t ? `profile=${t.profile} passed=${t.passed} tests=${t.tests} pass=${t.pass} fail=${t.fail} outcome=${t.outcome} exit=${t.exit} reasons=${t.reasons || '-'} tree=${t.tree} (event ${t.seq}, run ${t.testRunId})` : 'not run'}`,
      `git evidence: ${gv ? `match=${gv.match} headUnchanged=${gv.headUnchanged} unexpected=${gv.unexpected} missing=${gv.missing} mismatched=${gv.mismatched} tree=${gv.tree} diff=${gv.diff} (event ${gv.seq})` : 'not verified'}`,
      `commit: ${cm ? `${cm.commit} (parent ${cm.parent}, event ${cm.seq})` : 'NOT COMMITTED'}`,
      'workspace: run-scoped clone; the original project was not modified',
      ...(t.identity === 'MXC_PROCESS_CONTAINER_SYNTHETIC' ? ['acceptance scope: SYNTHETIC_ENGINEERING_INTEGRATION; production TEST isolation NOT VERIFIED'] : []),
    ];
    const text = lines.join('\n') + '\n';
    const row = this.d.ledger.insertCodingResult({ resultId: `cres.${b64(18)}`, runId: p.runId, principalId: i.principalId, proposalId: p.proposalId, text, createdAtIso: this.iso() });
    if (row === 'DUPLICATE') { const existing = this.d.ledger.getCodingResultForPrincipal(i.principalId, p.proposalId); return existing ? { ok: true, result: existing } : this.deny('RESULT_UNAVAILABLE'); }
    return { ok: true, result: row };
  }

  /** The exact stored bytes, and only to the owner. */
  copyResult(principalId: string, proposalId: string): CodingResultRow | undefined { const r = this.d.ledger.getCodingResultForPrincipal(principalId, proposalId); return r?.kind === 'VERIFIED_CODING_RESULT' ? r : undefined; }
  copyProposal(principalId: string, proposalId: string): CodingResultRow | undefined { return this.d.ledger.getCodingResultForPrincipal(principalId, proposalId, 'PROPOSAL_ONLY_UNVERIFIED'); }

  copyAppliedResult(principalId: string, proposalId: string): CodingResultRow | undefined { return this.d.ledger.getCodingResultForPrincipal(principalId, proposalId, 'APPLIED_UNTESTED_RESULT'); }
  copyCommittedResult(principalId:string,proposalId:string){return this.d.ledger.getCodingResultForPrincipal(principalId,proposalId,'COMMITTED_UNTESTED_RESULT');}
  commitReview(principalId:string,origin:string,proposalId:string,message:string){
    const p=this.own(principalId,proposalId),applied=this.copyAppliedResult(principalId,proposalId);if(!p||!applied)throw Error('APPLIED_RESULT_REQUIRED');
    if(sha(p.canonicalJson)!==p.digest||!this.d.ledger.verifyCodingChain().ok)throw Error('COMMIT_INTEGRITY_FAILED');
    const root=this.liveRoot(p.projectId)!;
    const appliedAt=this.lastEvent(p.proposalId,'APPLY','REVIEWED_APPLY_STARTED');
    if(!appliedAt||JSON.parse(appliedAt.detailJson).root!==root||this.d.ledger.getRunDetailForPrincipal(principalId,p.runId)?.projectId!==p.projectId)throw Error('APPLIED_PROJECT_BINDING_CHANGED');
    const branch=this.d.git.branchOf(root),proposal=this.proposalOf(p),observed=this.d.git.observe(root,p.baseHead,proposal);
    if(!observed.ok||!observed.evidence.match)throw Error('COMMIT_WORKTREE_CHANGED');
    const identity='my-centcom <my-centcom@localhost.invalid>',binding=JSON.stringify({principalId,origin,proposalId,digest:p.digest,root,appliedId:applied.resultId,applied:applied.sha256,branch,paths:proposal.operations.map(o=>({path:o.path,sha256:o.contentSha256})),identity,message:message.trim(),parent:p.baseHead});
    return{challenge:this.d.authority.commitChallenge(binding),binding,projectId:p.projectId,target:root,parent:p.baseHead,branch,message:message.trim(),identity};
  }
  reviewedCommit(i:{principalId:string;origin:string;proposalId:string;message:string;challenge:string}){
    const p=this.own(i.principalId,i.proposalId);if(!p)return this.deny('PROPOSAL_UNKNOWN');
    const existing=this.copyCommittedResult(i.principalId,i.proposalId);if(existing)return{ok:true,result:existing,duplicate:true};
    const review=this.commitReview(i.principalId,i.origin,i.proposalId,i.message);if(review.challenge!==i.challenge)return this.deny('COMMIT_APPROVAL_INVALID');
    if(this.d.ledger.reserveCodingAction(p.proposalId,'reviewed_commit',sha(review.binding),this.iso())!=='NEW')return this.deny('COMMIT_UNRESOLVED');
    const scope={proposalId:p.proposalId,digest:p.digest,reviewKey:sha(review.binding)};
    const g=this.d.authority.grant({principalId:i.principalId,projectId:p.projectId,runId:p.runId,operation:'COMMIT',scope,lifetimeMs:60000});if(!g.ok)return g;
    this.ev(p,'COMMIT','COMMIT_INTENT','ALLOWED',{binding:scope.reviewKey,root:review.target,parent:p.baseHead});
    const candidate=this.d.git.prepareCommit({root:review.target,baseHead:p.baseHead,proposal:this.proposalOf(p),indexFile:join(this.d.journalsRoot,p.proposalId,'commit.index'),message:i.message});
    this.ev(p,'COMMIT','COMMIT_CANDIDATE','ALLOWED',candidate);
    if(candidate.branch!==review.branch)throw Error('COMMIT_BRANCH_CHANGED');
    const a=this.d.authority.authorize({principalId:i.principalId,projectId:p.projectId,runId:p.runId,operation:'COMMIT',scope,consume:true});if(!a.ok)return a;
    this.ev(p,'COMMIT','COMMIT_REF_AUTHORIZED','ALLOWED',{grantId:a.grantId,candidate:candidate.candidate,reviewKey:scope.reviewKey});
    this.d.git.finishCommit({root:review.target,...candidate,proposal:this.proposalOf(p)},true);
    return this.sealCommitted(p,candidate);
  }
  private sealCommitted(p:CodingProposalRow,c:{candidate:string;parent:string;tree:string;message:string;branch:string}){
    const applied=this.copyAppliedResult(p.principalId,p.proposalId),authorization=this.lastEvent(p.proposalId,'COMMIT','COMMIT_REF_AUTHORIZED');
    if(!applied||!authorization)throw Error('COMMIT_PROVENANCE_UNAVAILABLE');const approval=JSON.parse(authorization.detailJson);
    const text=['my-centcom local commit result','COMMITTED — NOT TESTED — LOCAL ONLY',`proposal: ${p.proposalId}`,`proposal digest: ${p.digest}`,`source run: ${p.runId}`,`project: ${p.projectId}`,`applied result: ${applied.resultId}`,`applied result SHA-256: ${applied.sha256}`,`COMMIT grant: ${approval.grantId}`,`approval: ${approval.reviewKey}`,`branch: ${c.branch}`,`commit: ${c.candidate}`,`parent: ${c.parent}`,`tree: ${c.tree}`,'author/committer: my-centcom <my-centcom@localhost.invalid>',`message: ${c.message}`,...this.proposalOf(p).operations.map(o=>`file: ${o.path} SHA-256=${o.contentSha256}`),'Independent commit verification: MATCH. Worktree/index clean. No push, test or source execution.',''].join('\n');
    const result=this.d.ledger.insertCodingResult({resultId:`cres.${b64(18)}`,runId:p.runId,principalId:p.principalId,proposalId:p.proposalId,text,kind:'COMMITTED_UNTESTED_RESULT',createdAtIso:this.iso()});if(result==='DUPLICATE')throw Error('COMMIT_RESULT_CONFLICT');
    this.d.ledger.finishCodingAction(p.proposalId,'reviewed_commit',{ok:true,state:'COMMITTED_UNTESTED',result});return{ok:true,result};
  }
  recoverReviewedCommits(): void {
    if(!this.d.ledger.verifyCodingChain().ok)return; // Untrusted durable evidence cannot authorize reconciliation.
    for(const id of this.d.ledger.unresolvedReviewedCommits()){
      const p=this.d.ledger.getCodingProposal(id);if(!p)continue;
      const existing=this.copyCommittedResult(p.principalId,id);if(existing){this.d.ledger.finishCodingAction(id,'reviewed_commit',{ok:true,state:'COMMITTED_UNTESTED',result:existing});continue;}
      const event=this.lastEvent(id,'COMMIT','COMMIT_CANDIDATE'),intent=this.lastEvent(id,'COMMIT','COMMIT_INTENT');let state='COMMIT_UNRESOLVED';
      try{if(event&&intent){const c=JSON.parse(event.detailJson),root=this.liveRoot(p.projectId),record=JSON.parse(intent.detailJson);if(root!==record.root)throw Error('ROOT_CHANGED');const head=this.d.git.headOf(root!);if(head===c.candidate){const authorized=this.lastEvent(id,'COMMIT','COMMIT_REF_AUTHORIZED');if(!authorized||JSON.parse(authorized.detailJson).candidate!==c.candidate)throw Error('COMMIT_AUTHORIZATION_UNPROVEN');this.d.git.finishCommit({root:root!,...c,proposal:this.proposalOf(p)},false);this.sealCommitted(p,c);continue;}state=head===c.parent?'COMMIT_REFUSED':'COMMIT_CONFLICT';}}
      catch{state='COMMIT_UNRESOLVED';}
      this.ev(p,'COMMIT','COMMIT_RECOVERED','DENIED',{state});this.d.ledger.finishCodingAction(id,'reviewed_commit',{ok:false,state,code:'INTERRUPTED_COMMIT'});
    }
  }

  /** A subsequent, non-model transaction. It never changes the model run's authorities or immutable proposal delivery. */
  reviewedPatchView(principalId: string, origin: string, proposalId: string) {
    const p = this.own(principalId, proposalId); if (!p || !this.copyProposal(principalId, proposalId)) return undefined;
    try {
      const review = this.d.authority.reviewedPatch({ principalId, origin, projectId: p.projectId, proposalId, digest: p.digest, baseHead: p.baseHead });
      const old = this.d.ledger.readCodingActions(proposalId).find(a => a.action === 'reviewed_apply');
      const st = this.d.git.statusOf(review.target), valid = sha(p.canonicalJson) === p.digest && this.d.git.headOf(review.target) === p.baseHead && st.ok && st.entries.length === 0 && revalidateStored(p.canonicalJson, { root: review.target }).ok;
      return { ...review, state: old ? old.result === null ? 'APPLICATION_UNRESOLVED' : (old.result as { state?: string }).state ?? 'REFUSED' : valid ? 'APPROVAL_REQUIRED' : 'STALE_OR_CONFLICTING', eligible: !old && valid, result: this.copyAppliedResult(principalId, proposalId) ?? null };
    } catch { return undefined; }
  }

  reviewedApply(i: { principalId: string; origin: string; proposalId: string; projectId: string; digest: string; baseHead: string; challenge: string; action: 'apply' | 'cancel'; faults?: ApplyFaults }): Step<{ state: string; result?: CodingResultRow; duplicate?: boolean }> {
    const p = this.own(i.principalId, i.proposalId);
    const refuse = (code: string) => { if (p) this.ev(p, 'APPLY', 'REVIEWED_APPLY_REFUSED', 'DENIED', { code }); return this.deny(code); };
    if (!p || p.projectId !== i.projectId || p.digest !== i.digest || sha(p.canonicalJson) !== p.digest || p.baseHead !== i.baseHead || !this.copyProposal(i.principalId, p.proposalId)) return refuse('REVIEW_SCOPE_MISMATCH');
    const old = this.d.ledger.readCodingActions(p.proposalId).find(a => a.action === 'reviewed_apply');
    if (old) {
      if (!old.result) return refuse('APPLICATION_UNRESOLVED');
      const r = old.result as Step<{ state: string; result?: CodingResultRow }>;
      if (r.ok && r.result && !this.copyAppliedResult(i.principalId, p.proposalId)) return refuse('RESULT_UNAVAILABLE');
      return r.ok ? { ...r, duplicate: true } : r;
    }
    const view = this.reviewedPatchView(i.principalId, i.origin, p.proposalId);
    if (!view || view.challenge !== i.challenge) return refuse('REVIEW_APPROVAL_MISMATCH');
    if (!view.eligible) return refuse('PROJECT_CHANGED');
    if (this.d.ledger.reserveCodingAction(p.proposalId, 'reviewed_apply', p.digest, this.iso()) !== 'NEW') return refuse('APPLICATION_UNRESOLVED');
    const finish = <T extends Step<{ state: string; result?: CodingResultRow }>>(r: T): T => { this.d.ledger.finishCodingAction(p.proposalId, 'reviewed_apply', r); return r; };
    if (i.action === 'cancel') { this.ev(p, 'APPLY', 'REVIEWED_APPLY_CANCELLED', 'DENIED', {}); return finish({ ok: true, state: 'CANCELLED' }); }
    const approval = this.d.authority.approveReviewedPatch(i);
    if (!approval.ok || !approval.reviewKey) return finish({ ok: false, code: approval.ok ? 'REVIEW_APPROVAL_MISMATCH' : approval.code, state: 'REFUSED' });
    const scope = { proposalId: p.proposalId, digest: p.digest, reviewKey: approval.reviewKey };
    const common = { principalId: i.principalId, projectId: p.projectId, runId: p.runId, scope };
    // BOTH authorities must admit before the first repository write; Git is rechecked after mutation too.
    const apply = this.d.authority.authorize({ ...common, operation: 'APPLY', consume: true });
    const git = this.d.authority.authorize({ ...common, operation: 'GIT_READ' });
    if (!apply.ok || !git.ok) return finish({ ok: false, code: !apply.ok ? apply.code : !git.ok ? git.code : 'NO_GRANT', state: 'REFUSED' });
    const root = this.liveRoot(p.projectId)!;
    const st = this.d.git.statusOf(root), rv = revalidateStored(p.canonicalJson, { root });
    if (!st.ok || st.entries.length || this.d.git.headOf(root) !== p.baseHead || !rv.ok || rv.digest !== p.digest || root !== view.target) return finish({ ok: false, code: 'PROJECT_CHANGED', state: 'REFUSED' });
    const journal = join(this.d.journalsRoot, p.proposalId, 'reviewed_apply');
    this.ev(p, 'APPLY', 'REVIEWED_APPLY_STARTED', 'ALLOWED', { root, baseHead: p.baseHead, digest: p.digest, reviewKey: approval.reviewKey, applyGrant: apply.grantId, gitGrant: git.grantId });
    try {
      const written = applyProposal({ workspaceRoot: root, journalDir: journal, proposalId: p.proposalId, proposalDigest: p.digest, proposal: rv.proposal, ...(i.faults ? { faults: i.faults } : {}) });
      if (!written.ok) { this.ev(p, 'APPLY', 'REVIEWED_APPLY_FAILED', 'DENIED', { state: written.state, code: written.code, ...(written.ioFailure ? { ioFailure: JSON.stringify(written.ioFailure) } : {}), ...(written.rollbackIoFailure ? { rollbackIoFailure: JSON.stringify(written.rollbackIoFailure) } : {}) }); return finish({ ok: false, code: written.code, state: written.state }); }
      const afterAuth = this.d.authority.authorize({ ...common, operation: 'GIT_READ' });
      if (!afterAuth.ok) return finish({ ok: false, code: afterAuth.code, state: 'APPLIED_GIT_UNVERIFIED' });
      const observed = this.d.git.observe(root, p.baseHead, rv.proposal);
      if (!observed.ok || !observed.evidence.match) { this.ev(p, 'GIT', 'REVIEWED_GIT_MISMATCH', 'DENIED', {}); return finish({ ok: false, code: 'GIT_VERIFICATION_FAILED', state: 'APPLIED_GIT_UNVERIFIED' }); }
      const e = observed.evidence;
      this.ev(p, 'GIT', 'REVIEWED_GIT_VERIFIED', 'ALLOWED', { tree: e.treeSha256, diff: e.diffSha256, head: e.headNow, reviewKey: scope.reviewKey });
      const text = ['my-centcom reviewed patch result', 'outcome: APPLIED — NOT TESTED — NOT COMMITTED', `proposal: ${p.proposalId}`, `proposal digest: ${p.digest}`, `source run: ${p.runId}`, `project: ${p.projectId}`, `target: ${root}`, `base HEAD: ${p.baseHead}`, `observed HEAD: ${e.headNow}`, `approval: ${scope.reviewKey}`, `APPLY grant: ${apply.grantId}`, `GIT_READ grant: ${git.grantId}`, 'independent Git verification: MATCH; no staged files; only approved paths and content', ...e.changes.map(c => `  ${c.xy} ${c.path} sha256=${c.sha256 ?? 'ABSENT'}`), `Git diff SHA-256: ${e.diffSha256}`, `Git tree SHA-256: ${e.treeSha256}`, 'Tests: NOT_RUN. No TEST or COMMIT authority issued. No automatic ChatGPT submission.', ''].join('\n');
      const inserted = this.d.ledger.insertCodingResult({ resultId: `cres.${b64(18)}`, runId: p.runId, principalId: p.principalId, proposalId: p.proposalId, text, kind: 'APPLIED_UNTESTED_RESULT', createdAtIso: this.iso() });
      if (inserted === 'DUPLICATE') return finish({ ok: false, code: 'RESULT_CONFLICT', state: 'APPLICATION_UNRESOLVED' });
      this.ev(p, 'APPLY', 'REVIEWED_APPLY_COMPLETED', 'ALLOWED', { result: inserted.resultId, sha256: inserted.sha256 });
      return finish({ ok: true, state: 'APPLIED_NOT_TESTED', result: inserted });
    } catch (e) {
      // A crash or storage failure must leave the durable reservation unresolved, never redispatch it.
      this.ev(p, 'APPLY', 'REVIEWED_APPLY_UNCERTAIN', 'DENIED', { ...(persistenceFailure(e) ? { ioFailure: JSON.stringify(persistenceFailure(e)) } : {}) });
      throw e;
    }
  }

  recoverReviewedPatches(): void {
    for (const id of this.d.ledger.unresolvedReviewedPatches()) {
      const p = this.d.ledger.getCodingProposal(id); if (!p) continue;
      const done = this.copyAppliedResult(p.principalId, id);
      if (done) { this.d.ledger.finishCodingAction(id, 'reviewed_apply', { ok: true, state: 'APPLIED_NOT_TESTED', result: done }); continue; }
      const start = this.lastEvent(id, 'APPLY', 'REVIEWED_APPLY_STARTED');
      const root = this.liveRoot(p.projectId), detail = start ? JSON.parse(start.detailJson) : undefined;
      let state = 'APPLICATION_UNRESOLVED';
      if (root && detail?.root === root && detail.digest === p.digest && existsSync(root) && realpathSync.native(root).toLowerCase() === root.toLowerCase()) {
        const recovered = recoverJournal({ workspaceRoot: root, journalDir: join(this.d.journalsRoot, id, 'reviewed_apply') });
        state = recovered.state === 'ROLLED_BACK' ? 'ROLLED_BACK' : recovered.state === 'ROLLBACK_INCOMPLETE' ? 'ROLLBACK_INCOMPLETE' : recovered.state === 'APPLIED' ? 'APPLIED_GIT_UNVERIFIED' : state;
      }
      this.ev(p, 'APPLY', 'REVIEWED_APPLY_RECOVERED', 'DENIED', { state });
      this.d.ledger.finishCodingAction(id, 'reviewed_apply', { ok: false, state, code: 'INTERRUPTED_APPLICATION' });
    }
  }

  /** A terminal, immutable proposal snapshot. No apply/test/Git/commit authority
   * is issued, consumed or inferred from copying it. */
  finalizeProposal(i: { principalId: string; proposalId: string; shownDigest: string }): Step<{ result: CodingResultRow }> {
    const p = this.own(i.principalId, i.proposalId); if (!p) return this.deny('PROPOSAL_UNKNOWN');
    if (i.shownDigest !== p.digest) return this.deny('DIGEST_MISMATCH');
    const previous = this.copyProposal(i.principalId, i.proposalId); if (previous) return { ok: true, result: previous };
    if (this.sealed(i.principalId, i.proposalId)) return this.deny('RESULT_SEALED_OR_CORRUPT');
    if (p.status !== 'SUBMITTED') return this.deny('NOT_PENDING', p.status);
    const auth = this.d.authority.authorize({ principalId: i.principalId, projectId: p.projectId, runId: p.runId, operation: 'PROPOSE' });
    if (!auth.ok) return this.deny(auth.code);
    if (this.d.ledger.readCodingActions(p.proposalId).some(a => a.action !== 'proposal' && a.result === null)) return this.deny('ACTION_UNCERTAIN');
    const view = this.describeForApproval(i.principalId, p.proposalId), root = this.liveRoot(p.projectId);
    if (!view?.preimagesValid || !root || this.d.git.headOf(root) !== p.baseHead) return this.deny('PROJECT_CHANGED');
    const run = this.d.ledger.getRunDetailForPrincipal(i.principalId, p.runId), capture = this.d.ledger.getCaptureByRun(i.principalId, p.runId);
    const text = ['my-centcom proposal — UNVERIFIED', 'outcome: PROPOSAL_ONLY_UNVERIFIED',
      `execution mode: ${isTrustedProposalRun(this.d.ledger, p.runId) ? 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY; OS isolation NOT VERIFIED' : 'STRICT_ISOLATED'}`,
      'verification: NOT TESTED; NOT APPLIED; post-application Git evidence NOT COLLECTED; NOT COMMITTED',
      `proposal: ${p.proposalId}`, `proposal digest: ${p.digest}`, `run: ${p.runId}`, `project: ${p.projectId}`, `base head: ${p.baseHead}`,
      `instruction capture: ${capture?.captureId ?? 'direct input'}`, `instruction fingerprint: ${run?.fingerprint ?? 'unknown'}`, 'provenance: validated canonical proposal from the run-scoped, audited MCP propose_change tool',
      'files and preimages:', ...view.operations.map(o => `  ${o.op} ${o.path}${o.to ? ' -> ' + o.to : ''} preimage=${o.preimageSha256 ?? 'NEW_FILE'} content=${o.contentSha256 ?? 'UNCHANGED_OR_DELETED'}`),
      'exact proposed diff:', view.diff, 'This proposal does not authorize applying, executing tests, creating a commit or submitting a ChatGPT message.', ''].join('\n');
    if (Buffer.byteLength(text, 'utf8') > 60000) return this.deny('PROPOSAL_COPY_TOO_LARGE');
    this.ev(p, 'PROPOSAL', 'PROPOSAL_ONLY_SEALED', 'ALLOWED', { digest: p.digest, verification: 'UNVERIFIED', bytes: Buffer.byteLength(text) });
    const row = this.d.ledger.insertCodingResult({ resultId: `cres.${b64(18)}`, runId: p.runId, principalId: i.principalId, proposalId: p.proposalId, text, kind: 'PROPOSAL_ONLY_UNVERIFIED', createdAtIso: this.iso() });
    if (row === 'DUPLICATE') { const stored = this.copyProposal(i.principalId, p.proposalId); return stored ? { ok: true, result: stored } : this.deny('RESULT_UNAVAILABLE'); }
    return { ok: true, result: row };
  }

  /** Transport preflight: rejected requests cannot reserve a later legitimate effect. Lifecycle guards remain independently enforced by each operation. */
  actionReady(principalId: string, proposalId: string, action: string): boolean {
    const p = this.own(principalId, proposalId); if (!p) return false;
    if (action === 'proposal') return !!this.copyProposal(principalId, proposalId) || (p.status === 'SUBMITTED' && !this.sealed(principalId, proposalId));
    if (this.sealed(principalId, proposalId) && !this.copyResult(principalId, proposalId)) return false;
    if (action !== 'finalize' && action !== 'git' && this.sealed(principalId, proposalId)) return false;
    if (action === 'apply') return p.status === 'SUBMITTED';
    if (action === 'reject') return p.status === 'SUBMITTED' || p.status === 'APPROVED';
    if (p.status !== 'APPLIED' && p.status !== 'COMMITTED') return false;
    if (action === 'test') return p.status === 'APPLIED';
    if (action === 'commit') {
      const t = this.lastEvent(proposalId, 'TEST', 'TEST_FINISHED');
      return p.status === 'APPLIED' && !!t && (JSON.parse(t.detailJson) as { passed?: boolean }).passed === true;
    }
    if (action === 'finalize') return !!this.lastEvent(proposalId, 'TEST', 'TEST_FINISHED') && !!this.lastEvent(proposalId, 'GIT', 'GIT_VERIFIED');
    return action === 'git';
  }

  // ---- crash recovery --------------------------------------------------------------------------------------------------------------------------
  /** After a daemon restart: every proposal left APPLYING is rolled back from its journal (never re-applied) and moved to a terminal state that says what is true. */
  recover(proposalIds: readonly string[]): { proposalId: string; found: boolean; state?: string; unrestored?: readonly string[] }[] {
    const out: { proposalId: string; found: boolean; state?: string; unrestored?: readonly string[] }[] = [];
    for (const id of proposalIds) {
      const p = this.d.ledger.getCodingProposal(id); if (!p || (p.status !== 'APPLYING' && p.status !== 'APPLY_UNCERTAIN')) continue;
      const { ws, journal } = this.paths(id);
      const r = recoverJournal({ workspaceRoot: existsSync(ws) ? realpathSync.native(ws) : ws, journalDir: journal });
      const next = !r.found ? 'APPLY_UNCERTAIN' : r.state === 'ROLLED_BACK' ? 'ROLLED_BACK' : r.state === 'APPLIED' ? 'APPLIED' : 'ROLLBACK_INCOMPLETE';
      this.d.ledger.transitionCodingProposal(id, ['APPLYING', 'APPLY_UNCERTAIN'], next, this.iso());
      this.ev(p, 'APPLY', 'RECOVERED', next === 'ROLLBACK_INCOMPLETE' || next === 'APPLY_UNCERTAIN' ? 'DENIED' : 'ALLOWED', { journal: r.found, state: next, unrestored: r.unrestored?.length ?? 0 });
      out.push({ proposalId: id, found: r.found, state: next, ...(r.unrestored ? { unrestored: r.unrestored } : {}) });
    }
    return out;
  }
}
void sha256Hex;
