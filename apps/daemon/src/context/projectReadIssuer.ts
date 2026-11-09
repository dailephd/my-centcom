import { randomBytes, createHash } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, readdirSync, realpathSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { PROJECT_READ_LIMITS, PROJECT_READ_TOOLS, PROJECT_PROPOSE_TOOLS, ProjectReadCapabilitySchema, type ProjectReadCapability } from '@my-centcom/contracts';
import type { PairedAuthority } from '../projects/pairedAuthority.js';
import { CodingAuthority } from '../projects/codingAuthority.js';
import type { SqliteLedger } from '../storage/sqliteLedger.js';
import { materializeProjectView, purgeProjectViews, removeProjectView, verifyProjectView, type ProjectViewResult } from './projectViewService.js';

/**
 * C07 run-scoped project-read CAPABILITY ISSUER (SW-074, daemon side). The only writer of capability descriptors.
 *
 * A descriptor is issued for ONE run of ONE approved project, and only while C03 still authorizes that run (the same admission rules as launch: enabled principal, verified
 * read operation, unexpired grant, project root still its own canonical path). It is a small file in a daemon-owned directory that the restricted agent identity can read but
 * not write (it lives under the project's .switchyard-data, which that identity cannot modify). The read service re-reads and re-verifies it on every request, so REVOCATION is
 * simply removing it: sweep() does so for expiry, revoked grants, disabled principals, an invalid project root and runs that are no longer active.
 *
 * Limit (reported): the MCP server is a separate Low-integrity process that cannot open the ledger, so revocation reaches it at the next request after the descriptor is removed.
 * sweep() runs on a short timer owned by the composition root; between a ledger revocation and the next sweep the capability remains valid (bounded by sweepIntervalMs).
 */

export type IssueDenied = 'TOOLS_INVALID' | 'RUN_UNKNOWN' | 'NOT_AUTHORIZED' | 'PROJECT_ROOT_INVALID' | 'WRITE_FAILED' | 'RUN_MISMATCH' | 'VIEW_UNAVAILABLE';
export type IssueResult =
  | { readonly ok: true; readonly capabilityId: string; readonly descriptorPath: string; readonly descriptorSha256: string; readonly expiresAt: string; readonly canonicalRoot: string; readonly view?: Extract<ProjectViewResult, { ok: true }> }
  | { readonly ok: false; readonly code: IssueDenied };

interface Active { coding?: boolean; viewId?: string; runId: string; principalId: string; projectId: string; pluginId: string; operationId: string; path: string; expiresAtMs: number }

const ACTIVE_STATES = new Set(['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'QUEUED']);

export interface ProjectReadIssuer {
  /** `proposeTool` is honoured ONLY from trusted composition after C03 authorized a PROPOSE grant for this run; a request can never set it. */
  issue(inv: { runId: string; projectId: string; pluginId: string; operationId: string; authorizationGrantId: string }, opts?: { lifetimeMs?: number; proposeTool?: boolean }): IssueResult;
  revoke(runId: string): boolean;
  /** Re-checks every active capability against C03 and the clock; removes the ones that no longer hold. Returns the revoked capability ids. */
  sweep(): string[];
  activeCount(): number;
  /** Number of descriptors from a previous daemon incarnation removed when this issuer started. */
  readonly orphansPurged: number;
  /** Number of run-scoped project views from a previous daemon incarnation removed when this issuer started (SW-077). */
  readonly viewsPurged: number;
  /** SW-077: re-verifies the run's project view against its manifest (exact file set, every digest). undefined when the run has no view. */
  verifyView(runId: string): { ok: boolean; problems: readonly string[]; files: number; viewId: string; manifestSha256: string } | undefined;
}

/** The production sweep period (the composition root's timer uses this constant). Worst-case latency from a ledger revocation to descriptor removal is this period plus one sweep. */
export const PROJECT_READ_SWEEP_INTERVAL_MS = 1000;

export function createProjectReadIssuer(o: { ledger: SqliteLedger; authority: PairedAuthority; grantsDir: string; now?: () => number; viewsRoot?: string }): ProjectReadIssuer {
  const now = o.now ?? Date.now;
  mkdirSync(o.grantsDir, { recursive: true });
  const dir = realpathSync.native(o.grantsDir);
  const active = new Map<string, Active>(); // capabilityId -> state
  // SW-075 DAEMON RESTART: the in-memory `active` map does not survive the daemon. Every descriptor left in the grants directory by a previous daemon incarnation belongs to a run that cannot
  // be resumed (its process tree died with, or was reconciled by, the daemon), so it is removed at start instead of staying valid until its own expiry (<= 15 minutes).
  let orphansPurged = 0;
  try { for (const f of readdirSync(dir)) if (/^cap.[A-Za-z0-9_-]+.json(.tmp)?$/.test(f)) { try { unlinkSync(join(dir, f)); orphansPurged += 1; } catch { /* in use or already gone */ } } } catch { /* an unreadable directory has nothing to purge */ }

  const viewsRoot = o.viewsRoot;
  const viewMeta = new Map<string, string>(); // viewId -> manifest sha256
  let viewsPurged = 0;
  if (viewsRoot) { mkdirSync(viewsRoot, { recursive: true }); viewsPurged = purgeProjectViews(viewsRoot); }
  const remove = (a: Active): void => { try { unlinkSync(a.path); } catch { /* already gone */ } if (viewsRoot && a.viewId) { removeProjectView(viewsRoot, a.viewId); viewMeta.delete(a.viewId); } };

  function canonicalRootOf(projectId: string): string | undefined {
    const root = o.ledger.getProjectRoot(projectId);
    if (!root) return undefined;
    try {
      const st = lstatSync(root);
      if (!st.isDirectory() || st.isSymbolicLink()) return undefined;
      const real = realpathSync.native(root);
      return (process.platform === 'win32' ? real.toLowerCase() === root.toLowerCase() : real === root) ? real : undefined;
    } catch { return undefined; }
  }

  return {
    issue(inv, opts) {
      const principalId = o.ledger.getRunOwnerPrincipalId(inv.runId);
      if (!principalId) return { ok: false, code: 'RUN_UNKNOWN' };
      const run = o.ledger.getRunDetailForPrincipal(principalId, inv.runId);
      if (!run) return { ok: false, code: 'RUN_UNKNOWN' };
      if (run.projectId !== inv.projectId || run.pluginId !== inv.pluginId || run.operationId !== inv.operationId) return { ok: false, code: 'RUN_MISMATCH' };
      const auth = o.authority.authorizeLaunch(principalId, run.projectId, run.pluginId, run.operationId);
      if (!auth) return { ok: false, code: 'NOT_AUTHORIZED' };
      if (opts?.proposeTool) {
        const coding = new CodingAuthority({ ledger: o.ledger, now });
        if (!(['INSPECT', 'PROPOSE'] as const).every((operation) => coding.authorize({ principalId, projectId: run.projectId, runId: run.runId, operation }).ok)) return { ok: false, code: 'NOT_AUTHORIZED' };
      }
      const root = canonicalRootOf(run.projectId);
      if (!root) return { ok: false, code: 'PROJECT_ROOT_INVALID' };
      const lifetime = Math.max(1000, Math.min(opts?.lifetimeMs ?? 10 * 60 * 1000, PROJECT_READ_LIMITS.maxLifetimeMs));
      const issuedMs = now();
      // SW-077: the reader serves a private COPY of the policy-allowed material; the capability root is the view, never the original project.
      let view: Extract<ProjectViewResult, { ok: true }> | undefined;
      if (viewsRoot) {
        const v = materializeProjectView({ sourceRoot: root, viewsRoot, projectId: run.projectId, runId: run.runId, grantId: auth.grantId, expiresAt: new Date(issuedMs + lifetime).toISOString(), now });
        if (!v.ok) return { ok: false, code: 'VIEW_UNAVAILABLE' };
        view = v; viewMeta.set(v.viewId, v.manifestSha256);
      }
      const capabilityId = `cap.${randomBytes(18).toString('base64url')}`;
      const cap: ProjectReadCapability = ProjectReadCapabilitySchema.parse({
        protocol: 'my-centcom.project-read/1', capabilityId, projectId: run.projectId, runId: run.runId, grantId: auth.grantId, canonicalRoot: view ? view.root : root,
        issuedAt: new Date(issuedMs).toISOString(), expiresAt: new Date(issuedMs + lifetime).toISOString(), tools: opts?.proposeTool === true ? [...PROJECT_READ_TOOLS, ...PROJECT_PROPOSE_TOOLS] : [...PROJECT_READ_TOOLS], auditRequired: true,
        limits: { maxFileBytes: PROJECT_READ_LIMITS.maxFileBytes, maxReadBytes: PROJECT_READ_LIMITS.maxReadBytes, maxListEntries: PROJECT_READ_LIMITS.maxListEntries, maxRequests: PROJECT_READ_LIMITS.maxRequests, maxTotalResponseBytes: PROJECT_READ_LIMITS.maxTotalResponseBytes },
      });
      const text = JSON.stringify(cap);
      const path = join(dir, `${capabilityId}.json`);
      try {
        const tmp = `${path}.tmp`;
        writeFileSync(tmp, text, { encoding: 'utf8', flag: 'wx' });
        renameSync(tmp, path);
        try { chmodSync(path, 0o444); } catch { /* ACLs, not mode bits, protect the file on Windows */ }
      } catch { if (view && viewsRoot) removeProjectView(viewsRoot, view.viewId); return { ok: false, code: 'WRITE_FAILED' }; }
      active.set(capabilityId, { coding: opts?.proposeTool === true, ...(view ? { viewId: view.viewId } : {}), runId: run.runId, principalId, projectId: run.projectId, pluginId: run.pluginId, operationId: run.operationId, path, expiresAtMs: issuedMs + lifetime });
      return { ok: true, capabilityId, descriptorPath: path, descriptorSha256: createHash('sha256').update(text).digest('hex'), expiresAt: cap.expiresAt, canonicalRoot: view ? view.root : root, ...(view ? { view } : {}) };
    },
    revoke(runId) {
      let any = false;
      for (const [id, a] of [...active]) if (a.runId === runId) { remove(a); active.delete(id); any = true; }
      return any;
    },
    sweep() {
      const revoked: string[] = [];
      for (const [id, a] of [...active]) {
        let keep = now() < a.expiresAtMs && o.authority.authorizeLaunch(a.principalId, a.projectId, a.pluginId, a.operationId) !== undefined && canonicalRootOf(a.projectId) !== undefined;
        if (keep && a.coding) { const coding = new CodingAuthority({ ledger: o.ledger, now }); keep = (['INSPECT', 'PROPOSE'] as const).every((operation) => coding.authorize({ principalId: a.principalId, projectId: a.projectId, runId: a.runId, operation }).ok); }
        if (keep) { const run = o.ledger.getRunDetailForPrincipal(a.principalId, a.runId); keep = run !== undefined && ACTIVE_STATES.has(run.lifecycleState); }
        if (!keep) { remove(a); active.delete(id); revoked.push(id); }
      }
      return revoked;
    },
    activeCount: () => active.size,
    orphansPurged,
    viewsPurged,
    verifyView(runId) {
      for (const a of active.values()) if (a.runId === runId && a.viewId && viewsRoot) { const m = viewMeta.get(a.viewId) ?? ''; return { ...verifyProjectView({ viewsRoot, viewId: a.viewId, expectedManifestSha256: m }), viewId: a.viewId, manifestSha256: m }; }
      return undefined;
    },
  };
}
