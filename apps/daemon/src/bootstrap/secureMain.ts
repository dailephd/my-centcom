import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, normalize, sep } from 'node:path';
import type { FastifyInstance } from 'fastify';
import { createDaemonApp } from './app.js';
import { createOperatorConsole, type OperatorActions, type OperatorConsole, type OperatorStream } from './operatorConsole.js';
import { PrivateDataRootError, assertOrInitializePrivateDataRoot, verifyPrivateDataFiles } from './privateDataRoot.js';
import { createOperationCatalog, type OperationCatalog } from '../plugins/registry/operationCatalog.js';
import { PairedAuthority } from '../projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../runs/durableIntentCoordinator.js';
import { SqliteLedger } from '../storage/sqliteLedger.js';

/**
 * Nonexecuting secure startup (B02-C/B02-E). Composes the existing C03/C05/C09 owners through the single
 * createDaemonApp factory in 'secure' mode. No driver, subprocess host, fixture token or
 * environment-derived credential is involved, and nothing here can launch a process.
 *
 * Data roots: a child of <projectRoot>\.switchyard-data is the PRODUCTION location and must pass the private
 * data root check (Windows DACL exactly {current user, SYSTEM}) before SQLite is opened and again for the
 * database files afterwards. The SW-034 scratch prefix remains permitted for bounded noninteractive tests and is
 * NOT claimed private. The attended operator console is created only when the caller passes operatorConsole.
 */

export const SECURE_DB_FILE_NAME = 'secure-ledger.db';
export const SCRATCH_OWNER_MARKER = '.sw034-owner';
/** Non-production test scratch location, relative to the project root (unchanged since SW-034). */
export const SCRATCH_DATA_PREFIX = join('.switchyard-dev', 'cache', 'sw034-b02c');
/** Default production data root, relative to the project root. A NEW directory so existing data is never rewritten. */
export const DEFAULT_PRIVATE_DATA_RELATIVE = join('.switchyard-data', 'private');
/** Operator grants are short-lived read grants that always require user confirmation. */
export const OPERATOR_GRANT_TTL_MS = 60 * 60 * 1000;

export type SecureStartupErrorCode =
  | 'PROJECT_ROOT_INVALID'
  | 'DATA_ROOT_INVALID'
  | 'DATA_ROOT_NOT_OWNED'
  | 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED'
  | 'APPROVED_PROJECT_INVALID'
  | 'OPERATOR_CONSOLE_INVALID'
  | 'OPERATOR_TTY_REQUIRED'
  | 'PORT_INVALID'
  | 'CATALOG_INVALID'
  | 'LEDGER_OPEN_FAILED'
  | 'LISTEN_FAILED';

/** Sanitized: carries only a fixed code, never paths, tokens or driver messages. */
export class SecureStartupError extends Error {
  constructor(public readonly code: SecureStartupErrorCode) {
    super(code);
    this.name = 'SecureStartupError';
  }
}

export interface SecureDaemonOptions {
  /** Absolute canonical root of the my-centcom checkout. */
  projectRoot: string;
  /** Optional; defaults to <projectRoot>\.switchyard-data\private. Otherwise a .switchyard-data child or the sw034 scratch prefix. */
  dataRoot?: string;
  /** Trusted local catalog; defaults to EMPTY (admits nothing). */
  operationCatalog?: OperationCatalog;
  /** The one Git project operator grants may name. Validated and registered through C03; omitted means grants are refused. */
  approvedProject?: { projectId: string; root: string };
  /** Creates the attended operator console in this process. Never reachable over HTTP; never created implicitly. */
  operatorConsole?: { input: NodeJS.ReadableStream & OperatorStream; output: NodeJS.WritableStream & OperatorStream; allowInjectedTestStreams?: boolean };
  /** 0 (ephemeral) .. 65535; loopback only. */
  port?: number;
  now?: () => number;
}

export interface SecureDaemon {
  port: number;
  url: string;
  app: FastifyInstance;
  /** Trusted in-process administration handle (pairing challenges, grants, revocation). Never reachable over HTTP. */
  authority: PairedAuthority;
  /** The attended operator console, present only when requested through options.operatorConsole. */
  operator?: OperatorConsole;
  /** Number of uncertain runs moved to UNKNOWN before listening. */
  recovered: number;
  close: () => Promise<void>;
}

const same = (a: string, b: string): boolean => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => p.replace(new RegExp(`\\${sep}+$`), '');

function canonicalExistingDir(p: unknown, code: SecureStartupErrorCode): string {
  if (typeof p !== 'string' || !isAbsolute(p) || p.split(/[\\/]+/).includes('..')) throw new SecureStartupError(code);
  try {
    if (lstatSync(p).isSymbolicLink()) throw new SecureStartupError(code);
    const real = trimSep(realpathSync.native(p));
    if (!same(real, trimSep(normalize(p)))) throw new SecureStartupError(code); // alias / junction / short name
    return real;
  } catch (e) {
    if (e instanceof SecureStartupError) throw e;
    throw new SecureStartupError(code);
  }
}

function verifyProjectRoot(projectRoot: unknown): string {
  const root = canonicalExistingDir(projectRoot, 'PROJECT_ROOT_INVALID');
  try {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { name?: unknown };
    if (pkg.name !== 'my-centcom' || !existsSync(join(root, 'manifest.txt')) || !existsSync(join(root, '.git'))) {
      throw new SecureStartupError('PROJECT_ROOT_INVALID');
    }
  } catch {
    throw new SecureStartupError('PROJECT_ROOT_INVALID');
  }
  return root;
}

interface PreparedDataRoot { dir: string; production: boolean }

function prepareDataRoot(root: string, requested: string | undefined): PreparedDataRoot {
  const dataParent = join(root, '.switchyard-data');
  const target = requested === undefined ? join(root, DEFAULT_PRIVATE_DATA_RELATIVE) : requested;
  if (typeof target !== 'string' || !isAbsolute(target) || target.split(/[\\/]+/).includes('..')) throw new SecureStartupError('DATA_ROOT_INVALID');
  const normalized = trimSep(normalize(target));
  const isDataParent = same(normalized, dataParent);
  const underProduction = normalized.length > dataParent.length && same(normalized.slice(0, dataParent.length + 1), dataParent + sep);
  const scratchPrefix = join(root, SCRATCH_DATA_PREFIX);
  const underScratch = normalized.length > scratchPrefix.length && same(normalized.slice(0, scratchPrefix.length + 1), scratchPrefix + sep);
  if (!isDataParent && !underProduction && !underScratch) throw new SecureStartupError('DATA_ROOT_INVALID');

  if (isDataParent) {
    // The shared runtime-data directory (and any database already in it) inherits broad permissions and is never rewritten.
    throw new SecureStartupError('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  }
  if (underProduction) {
    try {
      return { dir: assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: normalized }).canonicalDataRoot, production: true };
    } catch (e) {
      if (e instanceof PrivateDataRootError) throw new SecureStartupError(e.code);
      throw new SecureStartupError('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    }
  }

  // Test scratch (unchanged SW-034 behavior): every existing ancestor must be a real directory.
  const rel = normalized.slice(root.length + 1).split(sep);
  let cur = root;
  for (const part of rel) {
    cur = join(cur, part);
    if (existsSync(cur)) {
      canonicalExistingDir(cur, 'DATA_ROOT_INVALID');
    } else {
      mkdirSync(cur); // non-recursive: parents were verified one level at a time
    }
  }
  const dataDir = canonicalExistingDir(normalized, 'DATA_ROOT_INVALID');
  // Scratch is reusable only by its owner: an unmarked, non-empty directory is never touched.
  const marker = join(dataDir, SCRATCH_OWNER_MARKER);
  if (!existsSync(marker)) {
    if (readdirSync(dataDir).length > 0) throw new SecureStartupError('DATA_ROOT_NOT_OWNED');
    writeFileSync(marker, 'owned by SW-034 secure daemon scratch\n', { flag: 'wx' });
  }
  return { dir: dataDir, production: false };
}

const PROJECT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Registers the approved project once through C03 (which validates a canonical, non-link Git root). */
function ensureApprovedProject(authority: PairedAuthority, ledger: SqliteLedger, p: { projectId: string; root: string }): string {
  if (typeof p?.projectId !== 'string' || !PROJECT_ID.test(p.projectId) || typeof p.root !== 'string') throw new SecureStartupError('APPROVED_PROJECT_INVALID');
  try {
    const existing = ledger.getProjectRoot(p.projectId);
    if (existing === undefined) {
      authority.registerApprovedProject(p.projectId, p.root);
    } else if (!same(trimSep(realpathSync.native(p.root)), trimSep(existing))) {
      throw new Error('PROJECT_ID_REBOUND');
    }
    return p.projectId;
  } catch {
    throw new SecureStartupError('APPROVED_PROJECT_INVALID');
  }
}

/**
 * Adapts existing trusted C03/C04/C09 methods to the console's private actions. Nothing here decides policy:
 * issuance, expiry, single use and digest-only storage stay in PairedAuthority; the catalog stays the only source
 * of "verified"; the ledger only answers exact-id lookups.
 */
function createOperatorActions(deps: {
  authority: PairedAuthority; ledger: SqliteLedger; catalog: OperationCatalog; projectId: string | undefined; now: () => number;
}): OperatorActions {
  const { authority, ledger, catalog, projectId, now } = deps;
  return {
    issuePairingCodeForExtension(extensionId) {
      const c = authority.issuePairingChallenge(`chrome-extension://${extensionId}`);
      return { challengeId: c.challengeId, code: c.code, expiresAt: c.expiresAt };
    },
    grantVerifiedOperation(principalId, pluginId, operationId) {
      if (!projectId) throw new Error('NO_APPROVED_PROJECT');
      if (!ledger.principalIsEnabled(principalId)) throw new Error('PRINCIPAL_NOT_ACTIVE');
      const def = catalog.resolve({ pluginId, operationId });
      if (!def || def.verified !== true || def.effectClass !== 'read') throw new Error('OPERATION_NOT_VERIFIED');
      const expires = new Date(now() + OPERATOR_GRANT_TTL_MS);
      authority.grantOperation(principalId, projectId, pluginId, operationId, 'read', expires, true);
      return { expiresAt: expires.toISOString() };
    },
    revokeOperationGrant(principalId, pluginId, operationId) {
      if (!projectId) throw new Error('NO_APPROVED_PROJECT');
      let revoked = 0;
      for (const g of ledger.findGrants(principalId, projectId, pluginId, operationId)) {
        if (authority.revokeGrant(g.grantId)) revoked += 1;
      }
      return { revoked };
    },
    issuePendingRunApproval(runId) {
      const owner = ledger.getRunOwnerPrincipalId(runId);
      if (!owner) throw new Error('RUN_NOT_FOUND');
      const a = authority.issueLocalApprovalChallenge({ principalId: owner, runId });
      return { approvalId: a.approvalId, approvalCode: a.approvalCode, expiresAt: a.expiresAt };
    },
  };
}

export async function startSecureDaemon(options: SecureDaemonOptions): Promise<SecureDaemon> {
  const root = verifyProjectRoot(options?.projectRoot);
  const port = options.port === undefined ? 0 : options.port;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new SecureStartupError('PORT_INVALID');
  const consoleOpts = options.operatorConsole;
  if (consoleOpts !== undefined && (typeof consoleOpts?.input?.on !== 'function' || typeof consoleOpts?.output?.write !== 'function')) {
    throw new SecureStartupError('OPERATOR_CONSOLE_INVALID');
  }
  const data = prepareDataRoot(root, options.dataRoot); // production roots are verified private BEFORE SQLite is opened
  let catalog: OperationCatalog;
  try {
    catalog = options.operationCatalog ?? createOperationCatalog();
    if (typeof catalog?.resolve !== 'function') throw new Error('bad catalog');
  } catch {
    throw new SecureStartupError('CATALOG_INVALID');
  }

  let ledger: SqliteLedger;
  try {
    ledger = new SqliteLedger(join(data.dir, SECURE_DB_FILE_NAME)); // reopens and migrates; never resets
  } catch {
    throw new SecureStartupError('LEDGER_OPEN_FAILED');
  }
  if (data.production) {
    try {
      verifyPrivateDataFiles(data.dir); // database, WAL and SHM as created
    } catch {
      ledger.close();
      throw new SecureStartupError('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
    }
  }
  const now = options.now ?? Date.now;
  let app: FastifyInstance | undefined;
  let operator: OperatorConsole | undefined;
  try {
    let consoleRef: OperatorConsole | undefined;
    const authority = new PairedAuthority({
      ledger,
      now,
      resolveVerifiedOperationEffect: catalog.resolve,
      onPairingCompleted: (r) => consoleRef?.notify(`NOTICE paired principal-id=${r.principalId} extension-id=${r.origin.slice('chrome-extension://'.length)}`),
    });
    const projectId = options.approvedProject ? ensureApprovedProject(authority, ledger, options.approvedProject) : undefined;
    if (consoleOpts) {
      operator = createOperatorConsole({
        input: consoleOpts.input,
        output: consoleOpts.output,
        allowInjectedTestStreams: consoleOpts.allowInjectedTestStreams === true,
        actions: createOperatorActions({ authority, ledger, catalog, projectId, now }),
      });
      consoleRef = operator;
    }
    const coordinator = new DurableIntentCoordinator(ledger, now, authority);
    const recovered = coordinator.recoverOnStartup(); // exactly once, before any request is accepted
    app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger } });
    await app.listen({ host: '127.0.0.1', port });
    const addr = app.server.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : port;
    const server = app;
    let closed = false;
    return {
      port: boundPort,
      url: `http://127.0.0.1:${boundPort}`,
      app: server,
      authority,
      operator,
      recovered,
      close: async () => {
        if (closed) return;
        closed = true;
        operator?.close();
        try { await server.close(); } finally { ledger.close(); }
      },
    };
  } catch (e) {
    operator?.close();
    try { await app?.close(); } catch { /* not listening */ }
    ledger.close();
    throw e instanceof SecureStartupError ? e : new SecureStartupError('LISTEN_FAILED');
  }
}
