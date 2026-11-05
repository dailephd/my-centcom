import { DatabaseSync } from 'node:sqlite';
import { createHash, timingSafeEqual } from 'node:crypto';

/**
 * C09 durable ledger (B02-A). Sole owner of SQL and transactions.
 * Secrets are never stored: only SHA-256 digests of random high-entropy values.
 * Database file permissions are NOT restricted by this module (no ACL enforcement is claimed).
 */

export const LEDGER_SCHEMA_VERSION = 2;
export const MAX_PAIRING_FAILED_ATTEMPTS = 5;

export type LifecycleStateName =
  | 'CREATED' | 'AWAITING_USER_APPROVAL' | 'QUEUED' | 'STARTING' | 'RUNNING'
  | 'WAITING_AGENT_APPROVAL' | 'CANCEL_REQUESTED' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | 'UNKNOWN';

const STATE_LIST = [
  'CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING',
  'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED', 'COMPLETED', 'FAILED', 'CANCELLED', 'UNKNOWN',
];
const STATE_CHECK = STATE_LIST.map((s) => `'${s}'`).join(',');

/** Schema version 1 (SW-031). Kept verbatim so v1 databases can be created and migrated in tests. */
export const SCHEMA_V1_SQL = `
CREATE TABLE IF NOT EXISTS projects (
  project_id TEXT PRIMARY KEY CHECK (length(project_id) > 0),
  canonical_root TEXT NOT NULL UNIQUE CHECK (length(canonical_root) > 0),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS principals (
  principal_id TEXT PRIMARY KEY,
  exact_origin TEXT NOT NULL CHECK (exact_origin LIKE 'chrome-extension://%'),
  token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
  token_expires_at TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS grants (
  grant_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  plugin_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  max_effect_class TEXT NOT NULL CHECK (max_effect_class IN ('read','write_project','external_network','destructive')),
  expires_at TEXT NOT NULL,
  requires_confirmation INTEGER NOT NULL CHECK (requires_confirmation IN (0,1))
);
CREATE INDEX IF NOT EXISTS grants_lookup ON grants(principal_id, project_id, plugin_id, operation_id);
CREATE TABLE IF NOT EXISTS pairing_challenges (
  challenge_id TEXT PRIMARY KEY,
  exact_origin TEXT NOT NULL CHECK (exact_origin LIKE 'chrome-extension://%'),
  code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64),
  expires_at TEXT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  consumed_at TEXT
);
CREATE TABLE IF NOT EXISTS run_intents (
  run_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  request_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL CHECK (length(request_fingerprint) = 64),
  project_id TEXT NOT NULL REFERENCES projects(project_id),
  plugin_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  prompt_text TEXT NOT NULL,
  lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN (${STATE_CHECK})),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (principal_id, request_id),
  UNIQUE (principal_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS run_events (
  run_id TEXT NOT NULL REFERENCES run_intents(run_id),
  sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
  state TEXT NOT NULL CHECK (state IN (${STATE_CHECK})),
  occurred_at TEXT NOT NULL,
  reason TEXT,
  PRIMARY KEY (run_id, sequence_no)
);
`;

/** Additive migration 1 -> 2 (SW-032): one-time trusted approval challenges. */
export const MIGRATION_V2_SQL = `
CREATE TABLE approval_challenges (
  approval_id TEXT PRIMARY KEY CHECK (length(approval_id) >= 16),
  run_id TEXT NOT NULL REFERENCES run_intents(run_id),
  principal_id TEXT NOT NULL REFERENCES principals(principal_id),
  code_sha256 TEXT NOT NULL CHECK (length(code_sha256) = 64),
  request_fingerprint TEXT NOT NULL CHECK (length(request_fingerprint) = 64),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX approval_challenges_run_idx ON approval_challenges(run_id);
`;

export interface RunDetail extends RunRow {
  fingerprint: string;
  projectId: string;
  pluginId: string;
  operationId: string;
}

export interface ApprovalRow {
  approvalId: string;
  runId: string;
  principalId: string;
  codeSha256: string;
  fingerprint: string;
  expiresAt: string;
  consumedAt: string | null;
}

export type DecisionPlan =
  | { kind: 'APPLY'; states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>; consumeApproval?: boolean }
  | { kind: 'REPLAY' }
  | { kind: 'REJECT'; code: string };

export type DecisionResult =
  | { kind: 'NOT_FOUND' }
  | { kind: 'APPLIED'; run: RunRow }
  | { kind: 'REPLAY'; run: RunRow }
  | { kind: 'REJECTED'; code: string };

export interface PrincipalRow {
  principalId: string;
  exactOrigin: string;
  tokenExpiresAt: string;
  enabled: boolean;
}

export interface GrantRow {
  grantId: string;
  maxEffectClass: string;
  expiresAt: string;
  requiresConfirmation: boolean;
}

export interface RunRow {
  runId: string;
  principalId: string;
  lifecycleState: LifecycleStateName;
  createdAt: string;
  updatedAt: string;
}

export interface ReserveIntentInput {
  runId: string;
  principalId: string;
  requestId: string;
  idempotencyKey: string;
  fingerprint: string;
  projectId: string;
  pluginId: string;
  operationId: string;
  promptText: string;
  /** Ordered states; first is initial (CREATED), last is the resulting current state. */
  states: ReadonlyArray<{ state: LifecycleStateName; reason: string }>;
  nowIso: string;
}

export type ReserveIntentResult =
  | { kind: 'CREATED'; run: RunRow }
  | { kind: 'DUPLICATE'; run: RunRow }
  | { kind: 'CONFLICT' };

export type RedeemResult = 'OK' | 'INVALID' | 'EXPIRED' | 'LOCKED' | 'USED' | 'ORIGIN';

export const sha256Hex = (data: string | Buffer): string =>
  createHash('sha256').update(data).digest('hex');

function digestEquals(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}

export class SqliteLedger {
  private readonly db: DatabaseSync;
  private open = true;

  constructor(dbPath: string) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA foreign_keys=ON');
    this.db.exec('PRAGMA journal_mode=WAL');
    this.db.exec('PRAGMA busy_timeout=5000');
    const row = this.db.prepare('PRAGMA user_version').get() as { user_version: number };
    if (row.user_version > LEDGER_SCHEMA_VERSION) {
      this.db.close();
      this.open = false;
      throw new Error('LEDGER_SCHEMA_TOO_NEW');
    }
    if (row.user_version < LEDGER_SCHEMA_VERSION) {
      try {
        // One transaction: a failed migration leaves the database at its previous version, unchanged.
        this.immediate(() => {
          const from = (this.db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;
          if (from < 1) this.db.exec(SCHEMA_V1_SQL);
          if (from < 2) this.db.exec(MIGRATION_V2_SQL);
          this.db.exec(`PRAGMA user_version=${LEDGER_SCHEMA_VERSION}`);
        });
      } catch (err) {
        this.db.close();
        this.open = false;
        throw err;
      }
    }
  }

  close(): void {
    if (this.open) {
      this.db.close();
      this.open = false;
    }
  }

  private immediate<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      this.db.exec('COMMIT');
      return out;
    } catch (err) {
      try { this.db.exec('ROLLBACK'); } catch { /* already rolled back */ }
      throw err;
    }
  }

  // ---- projects -----------------------------------------------------------
  insertProject(projectId: string, canonicalRoot: string, createdAt: string): void {
    this.db
      .prepare('INSERT INTO projects (project_id, canonical_root, created_at) VALUES (?, ?, ?)')
      .run(projectId, canonicalRoot, createdAt);
  }

  getProjectRoot(projectId: string): string | undefined {
    const r = this.db.prepare('SELECT canonical_root FROM projects WHERE project_id = ?').get(projectId) as
      | { canonical_root: string } | undefined;
    return r?.canonical_root;
  }

  // ---- pairing ------------------------------------------------------------
  insertChallenge(challengeId: string, origin: string, codeSha256: string, expiresAtIso: string): void {
    this.db
      .prepare('INSERT INTO pairing_challenges (challenge_id, exact_origin, code_sha256, expires_at) VALUES (?, ?, ?, ?)')
      .run(challengeId, origin, codeSha256, expiresAtIso);
  }

  /**
   * Atomic single-use redemption. A wrong code persists its failed-attempt increment; an origin
   * mismatch is denied without counting (so a foreign origin cannot lock out the real extension).
   */
  redeemPairing(input: {
    challengeId: string;
    origin: string;
    codeSha256: string;
    nowMs: number;
    principalId: string;
    tokenSha256: string;
    tokenExpiresAtIso: string;
  }): RedeemResult {
    return this.immediate<RedeemResult>(() => {
      const ch = this.db
        .prepare('SELECT exact_origin, code_sha256, expires_at, failed_attempts, consumed_at FROM pairing_challenges WHERE challenge_id = ?')
        .get(input.challengeId) as
        | { exact_origin: string; code_sha256: string; expires_at: string; failed_attempts: number; consumed_at: string | null }
        | undefined;
      if (!ch) return 'INVALID';
      if (ch.exact_origin !== input.origin) return 'ORIGIN';
      if (ch.consumed_at !== null) return 'USED';
      if (Date.parse(ch.expires_at) <= input.nowMs) return 'EXPIRED';
      if (ch.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS) return 'LOCKED';
      if (!digestEquals(ch.code_sha256, input.codeSha256)) {
        this.db
          .prepare('UPDATE pairing_challenges SET failed_attempts = failed_attempts + 1 WHERE challenge_id = ?')
          .run(input.challengeId);
        return 'INVALID';
      }
      this.db
        .prepare('UPDATE pairing_challenges SET consumed_at = ? WHERE challenge_id = ?')
        .run(new Date(input.nowMs).toISOString(), input.challengeId);
      this.db
        .prepare('INSERT INTO principals (principal_id, exact_origin, token_sha256, token_expires_at, enabled) VALUES (?, ?, ?, ?, 1)')
        .run(input.principalId, ch.exact_origin, input.tokenSha256, input.tokenExpiresAtIso);
      return 'OK';
    });
  }

  findPrincipalByTokenSha256(tokenSha256: string): PrincipalRow | undefined {
    const r = this.db
      .prepare('SELECT principal_id, exact_origin, token_sha256, token_expires_at, enabled FROM principals WHERE token_sha256 = ?')
      .get(tokenSha256) as
      | { principal_id: string; exact_origin: string; token_sha256: string; token_expires_at: string; enabled: number }
      | undefined;
    if (!r || !digestEquals(r.token_sha256, tokenSha256)) return undefined;
    return {
      principalId: r.principal_id,
      exactOrigin: r.exact_origin,
      tokenExpiresAt: r.token_expires_at,
      enabled: r.enabled === 1,
    };
  }

  /** True if the origin belongs to a stored principal or an unconsumed challenge (used for CORS echo only). */
  isKnownOrigin(origin: string): boolean {
    const a = this.db.prepare('SELECT 1 AS x FROM principals WHERE exact_origin = ? LIMIT 1').get(origin);
    if (a) return true;
    const b = this.db
      .prepare('SELECT 1 AS x FROM pairing_challenges WHERE exact_origin = ? AND consumed_at IS NULL LIMIT 1')
      .get(origin);
    return Boolean(b);
  }

  // ---- grants -------------------------------------------------------------
  insertGrant(g: {
    grantId: string; principalId: string; projectId: string; pluginId: string; operationId: string;
    maxEffectClass: string; expiresAtIso: string; requiresConfirmation: boolean;
  }): void {
    this.db
      .prepare('INSERT INTO grants (grant_id, principal_id, project_id, plugin_id, operation_id, max_effect_class, expires_at, requires_confirmation) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(g.grantId, g.principalId, g.projectId, g.pluginId, g.operationId, g.maxEffectClass, g.expiresAtIso, g.requiresConfirmation ? 1 : 0);
  }

  /** Trusted-local revocation: deletes one stored grant. Returns true if a grant was removed. */
  revokeGrant(grantId: string): boolean {
    return Number(this.db.prepare('DELETE FROM grants WHERE grant_id = ?').run(grantId).changes) > 0;
  }

  /** Trusted-local revocation: disables a principal so its bearer no longer authorizes anything. */
  disablePrincipal(principalId: string): boolean {
    return Number(this.db.prepare('UPDATE principals SET enabled = 0 WHERE principal_id = ?').run(principalId).changes) > 0;
  }

  principalExists(principalId: string): boolean {
    return Boolean(this.db.prepare('SELECT 1 AS x FROM principals WHERE principal_id = ?').get(principalId));
  }

  findGrants(principalId: string, projectId: string, pluginId: string, operationId: string): GrantRow[] {
    const rows = this.db
      .prepare('SELECT grant_id, max_effect_class, expires_at, requires_confirmation FROM grants WHERE principal_id = ? AND project_id = ? AND plugin_id = ? AND operation_id = ?')
      .all(principalId, projectId, pluginId, operationId) as Array<{
        grant_id: string; max_effect_class: string; expires_at: string; requires_confirmation: number;
      }>;
    return rows.map((r) => ({
      grantId: r.grant_id,
      maxEffectClass: r.max_effect_class,
      expiresAt: r.expires_at,
      requiresConfirmation: r.requires_confirmation === 1,
    }));
  }

  // ---- run intents --------------------------------------------------------
  reserveIntent(input: ReserveIntentInput): ReserveIntentResult {
    return this.immediate<ReserveIntentResult>(() => {
      const byKey = this.selectRunBy('idempotency_key', input.principalId, input.idempotencyKey);
      const byReq = this.selectRunBy('request_id', input.principalId, input.requestId);
      if (byKey || byReq) {
        if (
          byKey && byReq && byKey.run.runId === byReq.run.runId &&
          byKey.fingerprint === input.fingerprint
        ) {
          return { kind: 'DUPLICATE', run: byKey.run };
        }
        return { kind: 'CONFLICT' };
      }
      const last = input.states[input.states.length - 1];
      this.db
        .prepare('INSERT INTO run_intents (run_id, principal_id, request_id, idempotency_key, request_fingerprint, project_id, plugin_id, operation_id, prompt_text, lifecycle_state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(input.runId, input.principalId, input.requestId, input.idempotencyKey, input.fingerprint,
          input.projectId, input.pluginId, input.operationId, input.promptText, last.state, input.nowIso, input.nowIso);
      const ev = this.db.prepare('INSERT INTO run_events (run_id, sequence_no, state, occurred_at, reason) VALUES (?, ?, ?, ?, ?)');
      input.states.forEach((s, i) => ev.run(input.runId, i + 1, s.state, input.nowIso, s.reason));
      return {
        kind: 'CREATED',
        run: {
          runId: input.runId, principalId: input.principalId, lifecycleState: last.state,
          createdAt: input.nowIso, updatedAt: input.nowIso,
        },
      };
    });
  }

  private selectRunBy(column: 'idempotency_key' | 'request_id', principalId: string, value: string):
    { run: RunRow; fingerprint: string } | undefined {
    const sql = `SELECT run_id, principal_id, request_fingerprint, lifecycle_state, created_at, updated_at FROM run_intents WHERE principal_id = ? AND ${column} = ?`;
    const r = this.db.prepare(sql).get(principalId, value) as
      | { run_id: string; principal_id: string; request_fingerprint: string; lifecycle_state: LifecycleStateName; created_at: string; updated_at: string }
      | undefined;
    if (!r) return undefined;
    return {
      fingerprint: r.request_fingerprint,
      run: { runId: r.run_id, principalId: r.principal_id, lifecycleState: r.lifecycle_state, createdAt: r.created_at, updatedAt: r.updated_at },
    };
  }

  getRunForPrincipal(principalId: string, runId: string): RunRow | undefined {
    const r = this.db
      .prepare('SELECT run_id, principal_id, lifecycle_state, created_at, updated_at FROM run_intents WHERE run_id = ? AND principal_id = ?')
      .get(runId, principalId) as
      | { run_id: string; principal_id: string; lifecycle_state: LifecycleStateName; created_at: string; updated_at: string }
      | undefined;
    return r
      ? { runId: r.run_id, principalId: r.principal_id, lifecycleState: r.lifecycle_state, createdAt: r.created_at, updatedAt: r.updated_at }
      : undefined;
  }

  /**
   * Restart reconciliation: runs recorded as possibly executing become UNKNOWN exactly once.
   * The caller supplies the shared lifecycle validator, which is invoked for every row; if it throws,
   * the whole reconciliation rolls back. Never produces QUEUED/COMPLETED/FAILED and never launches anything.
   */
  recoverUncertainRuns(
    uncertainStates: readonly LifecycleStateName[],
    validateTransition: (from: LifecycleStateName, to: LifecycleStateName) => void,
    reason: string,
    nowIso: string
  ): number {
    return this.immediate<number>(() => {
      const placeholders = uncertainStates.map(() => '?').join(',');
      const rows = this.db
        .prepare(`SELECT run_id, lifecycle_state FROM run_intents WHERE lifecycle_state IN (${placeholders}) ORDER BY run_id`)
        .all(...uncertainStates) as Array<{ run_id: string; lifecycle_state: LifecycleStateName }>;
      for (const r of rows) {
        validateTransition(r.lifecycle_state, 'UNKNOWN');
        this.appendState(r.run_id, 'UNKNOWN', reason, nowIso);
      }
      return rows.length;
    });
  }

  /** Appends one gap-free ordered event and updates the run state. Must run inside a transaction. */
  private appendState(runId: string, state: LifecycleStateName, reason: string, nowIso: string): void {
    const seq = this.db.prepare('SELECT COALESCE(MAX(sequence_no), 0) + 1 AS n FROM run_events WHERE run_id = ?').get(runId) as { n: number };
    this.db.prepare('UPDATE run_intents SET lifecycle_state = ?, updated_at = ? WHERE run_id = ?').run(state, nowIso, runId);
    this.db.prepare('INSERT INTO run_events (run_id, sequence_no, state, occurred_at, reason) VALUES (?, ?, ?, ?, ?)').run(runId, seq.n, state, nowIso, reason);
  }

  // ---- approval challenges ------------------------------------------------
  insertApprovalChallenge(a: {
    approvalId: string; runId: string; principalId: string; codeSha256: string;
    fingerprint: string; expiresAtIso: string; createdAtIso: string;
  }): void {
    this.db
      .prepare('INSERT INTO approval_challenges (approval_id, run_id, principal_id, code_sha256, request_fingerprint, expires_at, consumed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)')
      .run(a.approvalId, a.runId, a.principalId, a.codeSha256, a.fingerprint, a.expiresAtIso, a.createdAtIso);
  }

  principalIsEnabled(principalId: string): boolean {
    const r = this.db.prepare('SELECT enabled FROM principals WHERE principal_id = ?').get(principalId) as { enabled: number } | undefined;
    return r?.enabled === 1;
  }

  /**
   * Trusted-local lookup of the owning principal of one exact run id, for the attended operator console only.
   * Not exposed over HTTP; there is no listing or search.
   */
  getRunOwnerPrincipalId(runId: string): string | undefined {
    const r = this.db.prepare('SELECT principal_id FROM run_intents WHERE run_id = ?').get(runId) as { principal_id: string } | undefined;
    return r?.principal_id;
  }

  getRunDetailForPrincipal(principalId: string, runId: string): RunDetail | undefined {
    const r = this.db
      .prepare('SELECT run_id, principal_id, lifecycle_state, created_at, updated_at, request_fingerprint, project_id, plugin_id, operation_id FROM run_intents WHERE run_id = ? AND principal_id = ?')
      .get(runId, principalId) as
      | { run_id: string; principal_id: string; lifecycle_state: LifecycleStateName; created_at: string; updated_at: string; request_fingerprint: string; project_id: string; plugin_id: string; operation_id: string }
      | undefined;
    return r && {
      runId: r.run_id, principalId: r.principal_id, lifecycleState: r.lifecycle_state,
      createdAt: r.created_at, updatedAt: r.updated_at, fingerprint: r.request_fingerprint,
      projectId: r.project_id, pluginId: r.plugin_id, operationId: r.operation_id,
    };
  }

  /**
   * Single atomic decision point (BEGIN IMMEDIATE). `decide` runs inside the transaction on the
   * committed row and returns a plan; policy lives in C03/C05, storage and ordering live here.
   * If `decide` throws, or any write fails (including consuming the approval), everything rolls back.
   */
  applyDecision(
    principalId: string,
    runId: string,
    approvalId: string | undefined,
    nowIso: string,
    decide: (run: RunDetail, approval: ApprovalRow | undefined) => DecisionPlan
  ): DecisionResult {
    return this.immediate<DecisionResult>(() => {
      const run = this.getRunDetailForPrincipal(principalId, runId);
      if (!run) return { kind: 'NOT_FOUND' };
      let approval: ApprovalRow | undefined;
      if (approvalId !== undefined) {
        const a = this.db
          .prepare('SELECT approval_id, run_id, principal_id, code_sha256, request_fingerprint, expires_at, consumed_at FROM approval_challenges WHERE approval_id = ?')
          .get(approvalId) as
          | { approval_id: string; run_id: string; principal_id: string; code_sha256: string; request_fingerprint: string; expires_at: string; consumed_at: string | null }
          | undefined;
        if (a) {
          approval = {
            approvalId: a.approval_id, runId: a.run_id, principalId: a.principal_id, codeSha256: a.code_sha256,
            fingerprint: a.request_fingerprint, expiresAt: a.expires_at, consumedAt: a.consumed_at,
          };
        }
      }
      const plan = decide(run, approval);
      if (plan.kind === 'REJECT') return { kind: 'REJECTED', code: plan.code };
      if (plan.kind === 'REPLAY') return { kind: 'REPLAY', run };
      if (plan.consumeApproval) {
        if (!approval) throw new Error('APPROVAL_REQUIRED_FOR_CONSUME');
        const res = this.db
          .prepare('UPDATE approval_challenges SET consumed_at = ? WHERE approval_id = ? AND consumed_at IS NULL')
          .run(nowIso, approval.approvalId);
        if (Number(res.changes) !== 1) throw new Error('APPROVAL_ALREADY_CONSUMED');
      }
      for (const s of plan.states) this.appendState(runId, s.state, s.reason, nowIso);
      const updated = this.getRunDetailForPrincipal(principalId, runId) as RunDetail;
      return { kind: 'APPLIED', run: updated };
    });
  }

  countEvents(runId: string): number {
    const r = this.db.prepare('SELECT COUNT(*) AS n FROM run_events WHERE run_id = ?').get(runId) as { n: number };
    return r.n;
  }
}
