import { createHash, randomUUID } from 'node:crypto';
import type { SqliteLedger } from '../storage/sqliteLedger.js';
import { TRUSTED_CLI_WARNING, TRUSTED_CLI_WARNING_VERSION } from '@my-centcom/contracts';
import { CodingAuthority } from './codingAuthority.js';

export const TRUSTED_MODE = 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY' as const;
export type TrustedCliTarget = { principalId: string; origin: string; projectId: string; pluginId: string; operationId: string };
/** C03 consent is projected from the existing immutable C09 event chain. It is
 * not a substitute for operation grants or STRICT_ISOLATED readiness. Restart
 * deliberately expires execution consent; stored proposals remain retrievable. */
export class TrustedCliConsent {
  private readonly epoch = randomUUID();
  constructor(private readonly ledger: SqliteLedger, private readonly now: () => number = Date.now) {}
  private scope(t: TrustedCliTarget) {
    const p = this.ledger.listProvisionedOperations().find(p => p.pluginId === t.pluginId && p.operationId === t.operationId && p.enabled);
    const root = this.ledger.getProjectRoot(t.projectId);
    if (!p || !root || !this.ledger.principalIsEnabled(t.principalId) || !p.profileId.startsWith('codex-')) throw new Error('TRUSTED_CLI_TARGET_INVALID');
    const identity = { principalId: t.principalId, origin: t.origin, projectId: t.projectId, pluginId: t.pluginId, operationId: t.operationId, root, cli: p.executableSha256, manifest: p.manifestFingerprint, profile: p.profileId, epoch: this.epoch, warningVersion: TRUSTED_CLI_WARNING_VERSION };
    return { identity, key: createHash('sha256').update(JSON.stringify(identity)).digest('hex') };
  }
  status(t: TrustedCliTarget) {
    if (!this.ledger.verifyCodingChain().ok) throw new Error('AUDIT_UNAVAILABLE');
    const s = this.scope(t), last = this.ledger.readCodingEvents({ subjectId: 'trust.' + s.key }).pop();
    const d = last ? JSON.parse(last.detailJson) as { expiresAt?: number } : undefined;
    const challenge = createHash('sha256').update(s.key + ':' + (last?.recordSha256 ?? 'INITIAL') + ':' + Math.floor(this.now() / 120_000)).digest('hex');
    return { mode: TRUSTED_MODE, enabled: last?.event === 'TRUSTED_CLI_CONSENT_ACCEPTED' && Number(d?.expiresAt) > this.now(), scopeKey: s.key, challenge,
      consentId: last?.seq ?? null, warning: TRUSTED_CLI_WARNING, warningVersion: TRUSTED_CLI_WARNING_VERSION, cliSha256: s.identity.cli, profile: s.identity.profile, expiresAt: d?.expiresAt ?? null };
  }
  decide(t: TrustedCliTarget, action: 'accept' | 'revoke', challenge?: string, warningVersion?: string) {
    const s = this.status(t);
    if (challenge !== s.challenge || warningVersion !== TRUSTED_CLI_WARNING_VERSION) throw new Error('TRUSTED_CLI_CONSENT_MISMATCH');
    if (action === 'accept' && s.enabled) return s;
    this.ledger.appendCodingEvent({ at: new Date(this.now()).toISOString(), runId: 'consent.' + s.scopeKey, subjectKind: 'GRANT', subjectId: 'trust.' + s.scopeKey,
      event: action === 'accept' ? 'TRUSTED_CLI_CONSENT_ACCEPTED' : 'TRUSTED_CLI_CONSENT_REVOKED', decision: action === 'accept' ? 'ALLOWED' : 'DENIED',
      detail: { mode: TRUSTED_MODE, expiresAt: action === 'accept' ? this.now() + 600_000 : this.now(), cli: s.cliSha256, warningVersion: TRUSTED_CLI_WARNING_VERSION } });
    if (action === 'revoke') for (const e of this.ledger.readCodingEvents()) {
      if (e.event === 'MODEL_MODE_BOUND' && JSON.parse(e.detailJson).scopeKey === s.scopeKey) new CodingAuthority({ ledger: this.ledger, now: this.now }).revokeRun(e.runId);
    }
    return this.status(t);
  }
  bind(t: TrustedCliTarget, runId: string) {
    const s = this.status(t);
    if (!s.enabled) throw new Error('TRUSTED_CLI_CONSENT_REQUIRED');
    const run = this.ledger.getRunDetailForPrincipal(t.principalId, runId);
    if (!run || run.projectId !== t.projectId || run.pluginId !== t.pluginId || run.operationId !== t.operationId) throw new Error('TRUSTED_CLI_TARGET_INVALID');
    const previous = this.ledger.readCodingEvents({ runId }).find(e => e.event === 'MODEL_MODE_BOUND');
    if (previous) { if (JSON.parse(previous.detailJson).consentId !== s.consentId || JSON.parse(previous.detailJson).scopeKey !== s.scopeKey) throw new Error('TRUSTED_CLI_CONSENT_MISMATCH'); return; }
    this.ledger.appendCodingEvent({ at: new Date(this.now()).toISOString(), runId, subjectKind: 'GRANT', subjectId: runId, event: 'MODEL_MODE_BOUND', decision: 'ALLOWED',
      detail: { mode: TRUSTED_MODE, scopeKey: s.scopeKey, consentId: s.consentId, principalId: t.principalId, origin: t.origin, projectId: t.projectId, pluginId: t.pluginId, operationId: t.operationId, cli: s.cliSha256 } });
  }
  authorize(runId: string): boolean {
    try {
      if (!this.ledger.verifyCodingChain().ok) return false;
      const e = this.ledger.readCodingEvents({ runId }).find(e => e.event === 'MODEL_MODE_BOUND');
      if (!e) return false;
      const d = JSON.parse(e.detailJson);
      const s = this.status(d);
      return d.mode === TRUSTED_MODE && s.enabled && s.scopeKey === d.scopeKey && s.consentId === d.consentId;
    } catch { return false; }
  }
}
export function isTrustedProposalRun(ledger: SqliteLedger, runId: string): boolean {
  return ledger.readCodingEvents({ runId }).some(e => e.event === 'MODEL_MODE_BOUND' && JSON.parse(e.detailJson).mode === TRUSTED_MODE);
}
