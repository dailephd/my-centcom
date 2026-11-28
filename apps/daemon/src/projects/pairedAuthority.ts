import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, normalize, sep } from 'node:path';
import { EXTENSION_ORIGIN_PATTERN } from '@my-centcom/contracts';
import { GatewayInputs } from '@my-centcom/contracts';
import { verifyRemoteToken, type RemoteTokenVerifier, type RemotePrincipalContext } from './remoteTokenVerifier.js';
import { ApprovalRow, RunDetail, SqliteLedger, sha256Hex } from '../storage/sqliteLedger.js';
import { timingSafeEqual } from 'node:crypto';

/**
 * C03 secure authority (B02-A): canonical project roots, local-admin pairing issue, bearer
 * principals and exact operation grants. Application-level authorization only; this is NOT
 * OS-level filesystem containment.
 */

export const PAIRING_CHALLENGE_TTL_MS = 120_000;
export const BEARER_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

export type EffectClassName = 'read' | 'write_project' | 'external_network' | 'destructive';

export type VerifiedOperationEffect = { effectClass: EffectClassName; verified: true };

/**
 * Trusted operation-definition lookup injected by the composition root (a future C04 provides the
 * production implementation). Returning undefined means the operation is unknown: authorization fails closed.
 * There is deliberately no default resolver and no default effect class.
 */
export type OperationEffectResolver = (op: { pluginId: string; operationId: string }) => VerifiedOperationEffect | undefined;

export const APPROVAL_CHALLENGE_TTL_MS = 60_000;
/** SW-062: a native-bootstrap session bearer is short-lived; the worker silently re-establishes it through the registered native host. */
export const INSTALLATION_SESSION_TTL_MS = 8 * 60 * 60 * 1000;
export const INSTALLATION_MAX_FAILED_ATTEMPTS = 10;

export type ConsentMode = 'LOCAL_CONFIRM' | 'RUN_CLICK';

export interface CreatedInstallation {
  installationId: string;
  principalId: string;
  /** Returned ONCE to the trusted local installer, which protects it with DPAPI. Only its SHA-256 is stored in the ledger. */
  secret: string;
  extensionOrigin: string;
}

export type InstallationSessionResult =
  | { ok: true; principalId: string; bearerToken: string; expiresAt: string }
  /** `reason` is for the PRIVATE log only; the wire answer is identical for every refusal. */
  | { ok: false; reason: 'BAD_ORIGIN' | 'UNKNOWN' | 'REVOKED' | 'ORIGIN' | 'LOCKED' | 'SECRET' | 'PRINCIPAL_DISABLED' };

export interface PairedAuthorityOptions {
  ledger: SqliteLedger;
  resolveVerifiedOperationEffect: OperationEffectResolver;
  /** Injectable clock for expiry tests; defaults to Date.now. */
  now?: () => number;
  /**
   * Trusted in-process observer, called once after a pairing is committed. It receives only the same
   * non-secret receipt fields the pairing response already carries (never the bearer). Used by the
   * attended local operator console so a human can learn the new principal id. Errors are swallowed.
   */
  onPairingCompleted?: (receipt: { principalId: string; origin: string }) => void;
}

export interface IssuedApproval {
  approvalId: string;
  /** One-time secret returned once to the trusted in-process caller; only its SHA-256 is stored. */
  approvalCode: string;
  expiresAt: string;
}

export interface IssuedChallenge {
  challengeId: string;
  /** One-time code; returned once to the trusted local administrator and never stored or logged. */
  code: string;
  origin: string;
  expiresAt: string;
}

export interface AuthenticatedPrincipal {
  principalId: string;
  origin: string;
}

export type AuthenticateResult =
  | { ok: true; principal: AuthenticatedPrincipal }
  | { ok: false; reason: 'UNAUTHENTICATED' | 'ORIGIN_DENIED' };

export type PairResult =
  | { ok: true; principalId: string; bearerToken: string; pairedOrigin: string; expiresAt: string }
  /** `reason` is for the daemon's PRIVATE diagnostic log only. It is never put on the wire: the HTTP answer is identical for every refusal. */
  | { ok: false; reason: 'BAD_ORIGIN' | 'INVALID' | 'ORIGIN' | 'USED' | 'EXPIRED' | 'LOCKED' };

export class ProjectRootRejectedError extends Error {
  constructor(reason: string) {
    super(`PROJECT_ROOT_REJECTED: ${reason}`);
    this.name = 'ProjectRootRejectedError';
  }
}

const digestsEqual = (a: string, b: string): boolean => {
  const x = Buffer.from(a, 'hex');
  const y = Buffer.from(b, 'hex');
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
};
const b64url = (n: number): string => randomBytes(n).toString('base64url');
const sameCanonical = (a: string, b: string): boolean =>
  process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;

export class PairedAuthority {
  private readonly ledger: SqliteLedger;
  private readonly now: () => number;

  private readonly resolver: OperationEffectResolver;
  private readonly onPairingCompleted?: PairedAuthorityOptions['onPairingCompleted'];

  constructor(opts: PairedAuthorityOptions) {
    if (typeof opts.resolveVerifiedOperationEffect !== 'function') {
      throw new Error('RESOLVER_REQUIRED: a trusted operation-effect resolver must be injected');
    }
    this.ledger = opts.ledger;
    this.resolver = opts.resolveVerifiedOperationEffect;
    this.now = opts.now ?? Date.now;
    this.onPairingCompleted = opts.onPairingCompleted;
  }

  static isValidExtensionOrigin(origin: unknown): origin is string {
    return typeof origin === 'string' && EXTENSION_ORIGIN_PATTERN.test(origin);
  }

  // ---- trusted local administration (not exposed over HTTP) ----------------

  async authenticateRemote(verifier: RemoteTokenVerifier | undefined, bearer: string | undefined): Promise<RemotePrincipalContext | undefined> {
    const identity = await verifyRemoteToken(verifier, bearer, this.now());
    if (!identity) return undefined;
    const row = this.ledger.remotePrincipal(identity.issuer, identity.subject, identity.epoch);
    if (!row.enabled || row.epoch !== identity.epoch) return undefined;
    return { ...identity, principalId: row.principalId };
  }

  /** Independent of Chrome launch authorization. All disclosure grants are trusted-local only. */
  grantRemoteDisclosure(principalId: string, projectId: string, pluginId: string, scope: 'catalog' | 'read_documentation', expiresAt: Date): string {
    GatewayInputs.catalog.parse({ schemaVersion: 1, project_id: projectId });
    GatewayInputs.read_documentation.parse({ schemaVersion: 1, tool_id: pluginId });
    if (scope !== 'catalog' && scope !== 'read_documentation') throw new Error('INVALID_DISCLOSURE_SCOPE');
    const p = this.ledger.getRemotePrincipal(principalId);
    if (!p?.enabled || !this.canonicalDisclosureProject(projectId) || !Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= this.now()) throw new Error('REMOTE_GRANT_DENIED');
    const grantId = `grant.${b64url(18)}`;
    this.ledger.insertRemoteDisclosureGrant({ grantId, principalId, projectId, pluginId, scope, epoch: p.epoch, expiresAt: expiresAt.toISOString() });
    return grantId;
  }

  /** Local disclosure policy for READ preflight; transport independently requires run_read scope. */
  readAccessDisclosureDeadline(p: RemotePrincipalContext, pluginId: string, projectId: string): number | undefined {
    const row=this.ledger.getRemotePrincipal(p.principalId);
    if(!row?.enabled||row.epoch!==p.epoch||p.expiresAt<=this.now()||!this.canonicalDisclosureProject(projectId))return undefined;
    const deadlines=['catalog','read_documentation'].map(scope=>this.ledger.remoteDisclosureGrants(p.principalId,pluginId,scope as 'catalog'|'read_documentation',p.epoch,new Date(this.now()).toISOString(),projectId).map(g=>Date.parse(g.expiresAt)));
    if(deadlines.some(d=>!d.length))return undefined;
    return Math.min(p.expiresAt,...deadlines.map(d=>Math.max(...d)));
  }
  private canonicalDisclosureProject(projectId: string): boolean {
    const root = this.ledger.getProjectRoot(projectId);
    try { return !!root && !lstatSync(root).isSymbolicLink() && statSync(root).isDirectory() && sameCanonical(realpathSync.native(root), root) && existsSync(join(root, '.git')); } catch { return false; }
  }

  authorizeRemoteDisclosure(p: RemotePrincipalContext, pluginId: string, scope: 'catalog' | 'read_documentation', projectId?: string): boolean {
    if (p.expiresAt <= this.now() || !p.scopes.includes(`centcom:${scope}`)) return false;
    const row = this.ledger.getRemotePrincipal(p.principalId);
    if (!row?.enabled || row.epoch !== p.epoch) return false;
    return this.ledger.remoteDisclosureGrants(p.principalId, pluginId, scope, p.epoch, new Date(this.now()).toISOString(), projectId).some(g => this.canonicalDisclosureProject(g.projectId));
  }

  registerApprovedProject(projectId: string, absoluteRoot: string): string {
    if (typeof projectId !== 'string' || projectId.length === 0) throw new ProjectRootRejectedError('empty project id');
    if (typeof absoluteRoot !== 'string' || !isAbsolute(absoluteRoot)) throw new ProjectRootRejectedError('root must be absolute');
    if (absoluteRoot.split(/[\\/]+/).includes('..')) throw new ProjectRootRejectedError('traversal segments are not allowed');
    if (!existsSync(absoluteRoot)) throw new ProjectRootRejectedError('root does not exist');
    if (lstatSync(absoluteRoot).isSymbolicLink()) throw new ProjectRootRejectedError('root is a symbolic link');
    if (!statSync(absoluteRoot).isDirectory()) throw new ProjectRootRejectedError('root is not a directory');
    const canonical = realpathSync.native(absoluteRoot);
    const requested = normalize(absoluteRoot).replace(new RegExp(`\\${sep}+$`), '');
    if (!sameCanonical(canonical.replace(new RegExp(`\\${sep}+$`), ''), requested)) {
      throw new ProjectRootRejectedError('root is an alias (junction, symlink or short-name) of a different canonical path');
    }
    if (!existsSync(join(canonical, '.git'))) throw new ProjectRootRejectedError('root is not a Git working tree root');
    this.ledger.insertProject(projectId, canonical, new Date(this.now()).toISOString());
    return canonical;
  }

  issuePairingChallenge(exactExtensionOrigin: string): IssuedChallenge {
    if (!PairedAuthority.isValidExtensionOrigin(exactExtensionOrigin)) {
      throw new Error('INVALID_EXTENSION_ORIGIN');
    }
    const challengeId = `chal.${b64url(24)}`;
    const code = b64url(12); // 16 ASCII characters
    const expiresAt = new Date(this.now() + PAIRING_CHALLENGE_TTL_MS).toISOString();
    this.ledger.insertChallenge(challengeId, exactExtensionOrigin, sha256Hex(code), expiresAt);
    return { challengeId, code, origin: exactExtensionOrigin, expiresAt };
  }

  grantOperation(
    principalId: string, projectId: string, pluginId: string, operationId: string,
    maxEffectClass: EffectClassName, expiresAt: Date, requiresConfirmation = true, consentMode: ConsentMode = 'LOCAL_CONFIRM'
  ): string {
    if (!['read', 'write_project', 'external_network', 'destructive'].includes(maxEffectClass)) throw new Error('INVALID_EFFECT_CLASS');
    if (consentMode !== 'LOCAL_CONFIRM' && consentMode !== 'RUN_CLICK') throw new Error('INVALID_CONSENT_MODE');
    if (consentMode === 'RUN_CLICK') {
      // SW-062: the Run click may be the per-run consent ONLY for an operation the trusted resolver defines as verified read. Never widened by a request.
      const def = this.resolver({ pluginId, operationId });
      if (maxEffectClass !== 'read' || !def || def.verified !== true || def.effectClass !== 'read' || requiresConfirmation !== true) throw new Error('RUN_CLICK_REQUIRES_VERIFIED_READ');
    }
    if (!this.ledger.principalExists(principalId)) throw new Error('UNKNOWN_PRINCIPAL');
    const grantId = `grant.${b64url(18)}`;
    this.ledger.insertGrant({
      grantId, principalId, projectId, pluginId, operationId, maxEffectClass,
      expiresAtIso: expiresAt.toISOString(), requiresConfirmation, consentMode,
    });
    return grantId;
  }

  // ---- SW-062 installation trust (trusted local setup + native bootstrap) ------------------------------------------------------------------

  /** Trusted local installer only (never HTTP). Creates a revocable installation bound to ONE exact extension origin, with a stable principal. */
  createInstallation(exactExtensionOrigin: string): CreatedInstallation {
    if (!PairedAuthority.isValidExtensionOrigin(exactExtensionOrigin)) throw new Error('INVALID_EXTENSION_ORIGIN');
    const installationId = `inst.${b64url(18)}`;
    const principalId = `prin.${b64url(18)}`;
    const secret = b64url(32);
    this.ledger.createInstallation({
      installationId, principalId, extensionOrigin: exactExtensionOrigin, secretSha256: sha256Hex(secret),
      placeholderTokenSha256: sha256Hex(b64url(32)), nowIso: new Date(this.now()).toISOString(),
    });
    return { installationId, principalId, secret, extensionOrigin: exactExtensionOrigin };
  }

  /** Issues a fresh short-lived bearer for the installation's stable principal (rotating out the previous one). */
  issueInstallationSession(installationId: string, secret: string, origin: string): InstallationSessionResult {
    if (!PairedAuthority.isValidExtensionOrigin(origin)) return { ok: false, reason: 'BAD_ORIGIN' };
    const bearerToken = b64url(32);
    const expiresAt = new Date(this.now() + INSTALLATION_SESSION_TTL_MS).toISOString();
    const r = this.ledger.issueInstallationSession({
      installationId, origin, secretSha256: sha256Hex(secret), tokenSha256: sha256Hex(bearerToken), tokenExpiresAtIso: expiresAt, maxFailedAttempts: INSTALLATION_MAX_FAILED_ATTEMPTS,
    });
    if (r.kind !== 'OK') return { ok: false, reason: r.reason };
    return { ok: true, principalId: r.principalId, bearerToken, expiresAt };
  }

  /** Local admin channel (setup CLI): proves the installation secret WITHOUT rotating the extension's bearer. A wrong secret counts as a failed attempt. */
  verifyInstallationSecret(installationId: string, secret: string): string | undefined {
    const inst = this.ledger.getInstallation(installationId);
    if (!inst || inst.revokedAt !== null || inst.failedAttempts >= INSTALLATION_MAX_FAILED_ATTEMPTS) return undefined;
    if (!digestsEqual(inst.secretSha256, sha256Hex(secret))) { this.ledger.recordInstallationFailure(installationId); return undefined; }
    return this.ledger.principalIsEnabled(inst.principalId) ? inst.principalId : undefined;
  }

  revokeInstallation(installationId: string): boolean {
    return this.ledger.revokeInstallation(installationId, new Date(this.now()).toISOString());
  }

  /**
   * The consent a run of this operation needs, evaluated with the SAME admission rules as authorize(). RUN_CLICK only when an admitting grant says so;
   * anything else (including no grant) is LOCAL_CONFIRM, i.e. the separate trusted confirmation. A request can never choose this.
   */
  consentModeFor(principalId: string, projectId: string, pluginId: string, operationId: string): ConsentMode {
    if (!this.authorize(principalId, projectId, pluginId, operationId)) return 'LOCAL_CONFIRM';
    const def = this.resolver({ pluginId, operationId });
    if (!def || def.verified !== true || def.effectClass !== 'read') return 'LOCAL_CONFIRM';
    const nowMs = this.now();
    const ok = this.ledger.findGrants(principalId, projectId, pluginId, operationId).some(
      (g) => Date.parse(g.expiresAt) > nowMs && g.maxEffectClass === 'read' && g.requiresConfirmation === true && g.consentMode === 'RUN_CLICK'
    );
    return ok ? 'RUN_CLICK' : 'LOCAL_CONFIRM';
  }

  /** The verified effect class of an operation (undefined = unknown: fail closed). */
  effectClassOf(pluginId: string, operationId: string): EffectClassName | undefined {
    const def = this.resolver({ pluginId, operationId });
    return def && def.verified === true ? def.effectClass : undefined;
  }

  /** Trusted local revocation (not exposed over HTTP). */
  revokeGrant(grantId: string): boolean {
    return this.ledger.revokeGrant(grantId);
  }

  revokePrincipal(principalId: string): boolean {
    return this.ledger.disablePrincipal(principalId);
  }

  // ---- request-time decisions ----------------------------------------------

  completePairing(challengeId: string, code: string, origin: string): PairResult {
    if (!PairedAuthority.isValidExtensionOrigin(origin)) return { ok: false, reason: 'BAD_ORIGIN' };
    const principalId = `prin.${b64url(18)}`;
    const bearerToken = b64url(32);
    const nowMs = this.now();
    const expiresAt = new Date(nowMs + BEARER_TOKEN_TTL_MS).toISOString();
    const res = this.ledger.redeemPairing({
      challengeId, origin, codeSha256: sha256Hex(code), nowMs, principalId,
      tokenSha256: sha256Hex(bearerToken), tokenExpiresAtIso: expiresAt,
    });
    if (res !== 'OK') return { ok: false, reason: res };
    try { this.onPairingCompleted?.({ principalId, origin }); } catch { /* an observer can never affect pairing */ }
    return { ok: true, principalId, bearerToken, pairedOrigin: origin, expiresAt };
  }

  /** A valid bearer never overrides the origin: the exact stored origin is required on every call. */
  authenticate(bearer: string | undefined, origin: string | undefined): AuthenticateResult {
    if (!bearer) return { ok: false, reason: 'UNAUTHENTICATED' };
    const p = this.ledger.findPrincipalByTokenSha256(sha256Hex(bearer));
    if (!p || !p.enabled || Date.parse(p.tokenExpiresAt) <= this.now()) return { ok: false, reason: 'UNAUTHENTICATED' };
    if (!PairedAuthority.isValidExtensionOrigin(origin) || origin !== p.exactOrigin) {
      return { ok: false, reason: 'ORIGIN_DENIED' };
    }
    return { ok: true, principal: { principalId: p.principalId, origin: p.exactOrigin } };
  }

  isKnownOrigin(origin: string): boolean {
    return PairedAuthority.isValidExtensionOrigin(origin) && this.ledger.isKnownOrigin(origin);
  }

  /**
   * Provisional nonexecuting admission policy (SW-032): the operation must be defined by the trusted resolver
   * as verified `read`, and a stored, unexpired grant must name exactly this principal, project, plugin and
   * operation at effect class `read` with requires_confirmation=true. No effect-class ranking is applied:
   * every other class is denied. The request's own approval flag is never consulted here.
   */
  authorize(principalId: string, projectId: string, pluginId: string, operationId: string): boolean {
    return this.authorizeLaunch(principalId, projectId, pluginId, operationId) !== undefined;
  }

  /**
   * SW-051: the same admission rules as authorize(), evaluated again at launch time, returning the id of one stored grant that
   * satisfies them (for the AuthorizedInvocation) or undefined. A revoked grant, disabled principal, unknown or non-read operation,
   * or a project root that is no longer its own canonical path all deny. This decides nothing about processes or containment.
   */
  authorizeLaunch(principalId: string, projectId: string, pluginId: string, operationId: string): { grantId: string } | undefined {
    const def = this.resolver({ pluginId, operationId });
    if (!def || def.verified !== true || def.effectClass !== 'read') return undefined;
    if (!this.ledger.principalIsEnabled(principalId)) return undefined;
    const root = this.ledger.getProjectRoot(projectId);
    if (!root) return undefined;
    try {
      if (!existsSync(root) || !sameCanonical(realpathSync.native(root), root)) return undefined;
    } catch {
      return undefined;
    }
    const nowMs = this.now();
    const hit = this.ledger.findGrants(principalId, projectId, pluginId, operationId).find(
      (g) => Date.parse(g.expiresAt) > nowMs && g.maxEffectClass === 'read' && g.requiresConfirmation === true
    );
    return hit ? { grantId: hit.grantId } : undefined;
  }

  /**
   * Trusted, in-process-only issuance of a one-time approval proof for a pending run. This is NOT
   * exposed over HTTP and is not evidence of a real user gesture; a future UI channel must call it
   * only after a verified user action.
   */
  issueLocalApprovalChallenge(input: { principalId: string; runId: string }): IssuedApproval {
    const run = this.ledger.getRunDetailForPrincipal(input.principalId, input.runId);
    if (!run) throw new Error('APPROVAL_RUN_NOT_FOUND');
    if (run.lifecycleState !== 'AWAITING_USER_APPROVAL') throw new Error('APPROVAL_RUN_NOT_PENDING');
    if (!this.authorize(run.principalId, run.projectId, run.pluginId, run.operationId)) {
      throw new Error('APPROVAL_NOT_AUTHORIZED');
    }
    const approvalId = `appr.${b64url(24)}`;
    const approvalCode = b64url(32);
    const nowMs = this.now();
    const expiresAt = new Date(nowMs + APPROVAL_CHALLENGE_TTL_MS).toISOString();
    this.ledger.insertApprovalChallenge({
      approvalId, runId: run.runId, principalId: run.principalId, codeSha256: sha256Hex(approvalCode),
      fingerprint: run.fingerprint, expiresAtIso: expiresAt, createdAtIso: new Date(nowMs).toISOString(),
    });
    return { approvalId, approvalCode, expiresAt };
  }

  /** True iff the stored challenge is bound to this run/principal/fingerprint, unexpired, and the code matches. */
  verifyApprovalProof(run: RunDetail, approval: ApprovalRow, presentedCode: string, requireUnconsumed: boolean): boolean {
    if (approval.runId !== run.runId || approval.principalId !== run.principalId) return false;
    if (approval.fingerprint !== run.fingerprint) return false;
    if (requireUnconsumed && (approval.consumedAt !== null || Date.parse(approval.expiresAt) <= this.now())) return false;
    return digestsEqual(approval.codeSha256, sha256Hex(presentedCode));
  }
}
