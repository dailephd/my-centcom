import {RemoteCliExecution} from '../runs/remoteCliExecution.js';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { randomBytes, createHash } from 'node:crypto';
import { isAbsolute, join, normalize, sep } from 'node:path';
import { WorkflowService } from '../runs/workflowService.js';
import { lazySealer, type Dpapi, windowsDpapi } from '../storage/protectedSecrets.js';
import type { FastifyInstance } from 'fastify';
import { createDaemonApp } from './app.js';
import type { RemoteTokenVerifier } from '../projects/remoteTokenVerifier.js';
import { InstalledCliRegistrations } from '../plugins/registry/installedCliRegistration.js';
import { loadInstalledGateway } from './gatewayConfiguration.js';
import { startTunnelLifecycle, type TunnelHandle } from '../runtime/tunnelLifecycle.js';
import type { GatewayResourceMetadata } from '@my-centcom/contracts';
import { createGatewayCatalog, type GatewayRegistrationReview } from '../plugins/registry/gatewayCatalog.js';
import type { VerifiedCapabilityRegistry } from '../plugins/registry/verifiedCapabilityRegistry.js';
import { createOperatorConsole, type OperatorActions, type OperatorConsole, type OperatorStream } from './operatorConsole.js';
import { PrivateDataRootError, assertOrInitializePrivateDataRoot, verifyPrivateDataFiles } from './privateDataRoot.js';
import { createOperationCatalog, type OperationCatalog } from '../plugins/registry/operationCatalog.js';
import { checkInstalledCliLauncher, createInstalledCliExecutorFactory, createProvisionedExecution, reviewedTaskPresentation, type ProvisionedExecution } from '../runtime/provisionedExecution.js';
import { ExecutionTelemetry } from '../storage/executionTelemetry.js';
import type { OperationEffectResolver } from '../projects/pairedAuthority.js';
import { PairedAuthority } from '../projects/pairedAuthority.js';
import { DurableIntentCoordinator } from '../runs/durableIntentCoordinator.js';
import { SqliteLedger } from '../storage/sqliteLedger.js';
import { DIAG_LOG_DIR_NAME, DiagnosticLog, formatDiagLine } from '../storage/diagnosticLog.js';
import type { DiagLevel } from '@my-centcom/contracts';
import type { QueuedRunLauncher } from '../transports/http/secureRoutes.js';

/**
 * Nonexecuting secure startup (B02-C/B02-E). Composes the existing C03/C05/C09 owners through the single
 * createDaemonApp factory in 'secure' mode. No driver, subprocess host, fixture token or
 * environment-derived credential is involved, and nothing here can launch a process.
 *
 * Data roots: there is exactly ONE policy for every invocation (compiled main.js, tests, any local caller). The data
 * root must be a strict canonical child of <projectRoot>\.switchyard-data that passes the private data root check
 * (Windows DACL exactly {current user, SYSTEM}) before SQLite is opened, and the database files are verified again
 * afterwards. There is no scratch, test or skip mode: the SW-034 scratch location is not a secure data root. The
 * attended operator console is created only when the caller passes operatorConsole.
 */

export const SECURE_DB_FILE_NAME = 'secure-ledger.db';
/** Default production data root, relative to the project root. A NEW directory so existing data is never rewritten. */
export const DEFAULT_PRIVATE_DATA_RELATIVE = join('.switchyard-data', 'private');
/** Operator grants are short-lived read grants that always require user confirmation. */
export const OPERATOR_GRANT_TTL_MS = 60 * 60 * 1000;

export type SecureStartupErrorCode =
  | 'PROJECT_ROOT_INVALID'
  | 'DATA_ROOT_INVALID'
  | 'PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED'
  | 'APPROVED_PROJECT_INVALID'
  | 'OPERATOR_CONSOLE_INVALID'
  | 'OPERATOR_TTY_REQUIRED'
  | 'PORT_INVALID'
  | 'CATALOG_INVALID'
  | 'LEDGER_OPEN_FAILED'
  | 'ALREADY_RUNNING'
  | 'LISTEN_FAILED';

/** SW-062: the daemon's single-instance lock and runtime record live in <private data root>\run\ (never on a browser-reachable route). */
export const RUNTIME_DIR_NAME = 'run';
export const RUNTIME_RECORD_FILE = 'daemon.json';
export const RUNTIME_LOCK_FILE = 'daemon.lock';

function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === 'EPERM'; }
}

/** Exclusive create; a lock left by a dead process is replaced, a live one refuses the start (one daemon per private data root). */
function acquireInstanceLock(dataDir: string, instanceId: string): () => void {
  const dir = join(dataDir, RUNTIME_DIR_NAME);
  mkdirSync(dir, { recursive: true });
  const lock = join(dir, RUNTIME_LOCK_FILE);
  const body = JSON.stringify({ pid: process.pid, instanceId });
  try {
    writeFileSync(lock, body, { flag: 'wx' });
  } catch {
    let holder: { pid?: unknown } = {};
    try { holder = JSON.parse(readFileSync(lock, 'utf8')) as { pid?: unknown }; } catch { /* unreadable = stale */ }
    if (typeof holder.pid === 'number' && holder.pid !== process.pid && pidAlive(holder.pid)) throw new SecureStartupError('ALREADY_RUNNING');
    writeFileSync(lock, body);
  }
  return () => {
    try { const cur = JSON.parse(readFileSync(lock, 'utf8')) as { instanceId?: unknown }; if (cur.instanceId === instanceId) rmSync(lock, { force: true }); } catch { /* gone */ }
  };
}

/** Sanitized: carries only a fixed code, never paths, tokens or driver messages. */
export class SecureStartupError extends Error {
  constructor(public readonly code: SecureStartupErrorCode) {
    super(code);
    this.name = 'SecureStartupError';
  }
}

export interface SecureDaemonOptions {
  /** Trusted local configuration only. Omitted = no listener; no verifier = fail closed.
   * The issuer adapter must independently establish real credential validation.
   */
  gateway?: { port?: number; verifier?: RemoteTokenVerifier; registry?: VerifiedCapabilityRegistry; reviews?: readonly GatewayRegistrationReview[]; allowedOrigins?: readonly string[]; resourceMetadata?: GatewayResourceMetadata };
  /** Absolute canonical root of the my-centcom checkout. */
  projectRoot: string;
  /** Optional; defaults to <projectRoot>\.switchyard-data\private. Otherwise a strict child of <projectRoot>\.switchyard-data; always verified private. */
  dataRoot?: string;
  /** SW-062: per-file size cap of the rotated diagnostic log (default 1 MiB, minimum 1 KiB) and the minimum level recorded (default INFO). */
  diagnosticLogMaxBytes?: number;
  diagnosticMinLevel?: DiagLevel;
  /** Trusted local catalog; defaults to EMPTY (admits nothing). */
  operationCatalog?: OperationCatalog;
  /** The one Git project operator grants may name. Validated and registered through C03; omitted means grants are refused. */
  approvedProject?: { projectId: string; root: string };
  /** Creates the attended operator console in this process. Never reachable over HTTP; never created implicitly. */
  operatorConsole?: { input: NodeJS.ReadableStream & OperatorStream; output: NodeJS.WritableStream & OperatorStream; allowInjectedTestStreams?: boolean };
  /**
   * TRUSTED construction-time seam (SW-055), in-process only: builds the opaque port that runs approved work from THIS daemon's own
   * already-created owners, so the launcher shares the single ledger writer instead of opening a second one. Not reachable over HTTP,
   * not derived from an environment variable, flag or message, and not set by the ordinary entry point. Omitted = this daemon launches nothing.
   */
  createRunLauncher?: (owners: { ledger: SqliteLedger; authority: PairedAuthority; coordinator: DurableIntentCoordinator; now: () => number }) => QueuedRunLauncher;
  /** TRUSTED (SW-053): per-operation prompt ceiling in UTF-8 bytes (default 16384; above that only for stdin-transport operations). */
  promptCapBytes?: (pluginId: string, operationId: string) => number;
  /** SW-061 TRUSTED startup flag: also offer the benign DEV_SMOKE_PROFILES to the operator console. Default false. */
  devSmokeProfiles?: boolean;
  /** Trusted offline acceptance endpoint; honored only with devSmokeProfiles. Never accepted from HTTP or model arguments. */
  devMockResponsesPort?: number;
  /** Exact source binding for trusted, non-sensitive offline fixture acceptance. */
  syntheticTestAcceptance?: { sourceRoot: string; sourceSha256: string };
  /** 0 (ephemeral) .. 65535; loopback only. */
  port?: number;
  now?: () => number;
  /**
   * SW-062 TRUSTED startup flag: take the single-instance lock and publish <dataRoot>\run\daemon.json {port,pid,instanceId} for the native bootstrap host.
   * Set by the ordinary entry point when it is started by the host (MY_CENTCOM_PUBLISH_RUNTIME=1) and by the setup self-test. Default false.
   */
  publishRuntime?: boolean;
  /** SW-062: DPAPI implementation for the capture data key (tests on non-Windows may inject one). Production: Windows DPAPI CurrentUser. */
  dpapi?: Dpapi;
}

export interface SecureDaemon {
  gateway?: { port: number; url: string; app: FastifyInstance };
  port: number;
  url: string;
  app: FastifyInstance;
  /** Trusted in-process administration handle (pairing challenges, grants, revocation). Never reachable over HTTP. */
  authority: PairedAuthority;
  /** SW-062: the daemon diagnostic log (in-process handle for tests and the operator console). */
  diag: DiagnosticLog;
  /** The attended operator console, present only when requested through options.operatorConsole. */
  operator?: OperatorConsole;
  /** Number of uncertain runs moved to UNKNOWN before listening. */
  recovered: number;
  /** SW-060: provisioned operations re-verified and enabled at startup, and the ones whose re-verification failed (disabled for good). Absent when a test seam supplied the launcher. */
  provisioned?: { enabled: number; invalidated: readonly string[] };
  /** SW-062 trusted in-process handles (never reachable over HTTP): the workflow owner, the ledger for setup, and provisioning for setup/self-test. */
  workflow: WorkflowService;
  ledger: SqliteLedger;
  provisionedActions?: Pick<ProvisionedExecution, 'provisionOperation' | 'listProvisioned' | 'disableProvisioned'>;
  instanceId: string;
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

/**
 * The single data-root policy. Returns the canonical, verified-private directory or throws a sanitized code.
 * Nothing is created or opened before the checks pass; a rejected path leaves no trace.
 */
function prepareDataRoot(root: string, requested: string | undefined): string {
  const dataParent = join(root, '.switchyard-data');
  const target = requested === undefined ? join(root, DEFAULT_PRIVATE_DATA_RELATIVE) : requested;
  if (typeof target !== 'string' || !isAbsolute(target) || target.split(/[\\/]+/).includes('..')) throw new SecureStartupError('DATA_ROOT_INVALID');
  const normalized = trimSep(normalize(target));
  if (same(normalized, dataParent)) {
    // The shared runtime-data directory (and any database already in it) inherits broad permissions and is never rewritten.
    throw new SecureStartupError('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  }
  try {
    // Strict-child, real-directory and exact-DACL checks all live in the private data root owner.
    return assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: normalized }).canonicalDataRoot;
  } catch (e) {
    if (e instanceof PrivateDataRootError) throw new SecureStartupError(e.code);
    throw new SecureStartupError('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  }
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
  authority: PairedAuthority; ledger: SqliteLedger; resolve: OperationEffectResolver; projectId: string | undefined; now: () => number; provisioned: () => ProvisionedExecution | undefined; diag: DiagnosticLog;
}): OperatorActions {
  const { authority, ledger, resolve, projectId, now, provisioned, diag } = deps;
  return {
    recentDiagnostics: (count, correlationId) => diag.recent(count, correlationId).map(formatDiagLine),
    issuePairingCodeForExtension(extensionId) {
      const c = authority.issuePairingChallenge(`chrome-extension://${extensionId}`);
      diag.info('OPERATOR', 'pair.issue', 'PAIR_CHALLENGE_ISSUED', { outcome: 'OK', meta: { challengeId: c.challengeId, extensionId, expiresAt: c.expiresAt } });
      return { challengeId: c.challengeId, code: c.code, expiresAt: c.expiresAt };
    },
    grantVerifiedOperation(principalId, pluginId, operationId) {
      if (!projectId) throw new Error('NO_APPROVED_PROJECT');
      if (!ledger.principalIsEnabled(principalId)) throw new Error('PRINCIPAL_NOT_ACTIVE');
      const def = resolve({ pluginId, operationId });
      if (!def || def.verified !== true || def.effectClass !== 'read') throw new Error('OPERATION_NOT_VERIFIED');
      const expires = new Date(now() + OPERATOR_GRANT_TTL_MS);
      authority.grantOperation(principalId, projectId, pluginId, operationId, 'read', expires, true);
      diag.info('OPERATOR', 'grant', 'OPERATION_GRANTED', { outcome: 'OK', meta: { principalId, projectId, pluginId, operationId, expiresAt: expires.toISOString() } });
      return { expiresAt: expires.toISOString() };
    },
    grantRunClickOperation(principalId, pluginId, operationId) {
      if (!projectId) throw new Error('NO_APPROVED_PROJECT');
      if (!ledger.principalIsEnabled(principalId)) throw new Error('PRINCIPAL_NOT_ACTIVE');
      const def = resolve({ pluginId, operationId });
      if (!def || def.verified !== true || def.effectClass !== 'read') throw new Error('OPERATION_NOT_VERIFIED');
      const expires = new Date(now() + OPERATOR_GRANT_TTL_MS);
      authority.grantOperation(principalId, projectId, pluginId, operationId, 'read', expires, true, 'RUN_CLICK');
      diag.info('OPERATOR', 'grant', 'OPERATION_GRANTED', { outcome: 'OK', meta: { principalId, projectId, pluginId, operationId, consent: 'RUN_CLICK', expiresAt: expires.toISOString() } });
      return { expiresAt: expires.toISOString() };
    },
    revokeOperationGrant(principalId, pluginId, operationId) {
      if (!projectId) throw new Error('NO_APPROVED_PROJECT');
      let revoked = 0;
      for (const g of ledger.findGrants(principalId, projectId, pluginId, operationId)) {
        if (authority.revokeGrant(g.grantId)) revoked += 1;
      }
      diag.info('OPERATOR', 'revoke', 'OPERATION_GRANT_REVOKED', { outcome: 'OK', meta: { principalId, pluginId, operationId, revoked } });
      return { revoked };
    },
    issuePendingRunApproval(runId) {
      const owner = ledger.getRunOwnerPrincipalId(runId);
      if (!owner) throw new Error('RUN_NOT_FOUND');
      const a = authority.issueLocalApprovalChallenge({ principalId: owner, runId });
      diag.info('OPERATOR', 'approve.issue', 'APPROVAL_ISSUED', { outcome: 'OK', meta: { runId, approvalId: a.approvalId, expiresAt: a.expiresAt } });
      return { approvalId: a.approvalId, approvalCode: a.approvalCode, expiresAt: a.expiresAt };
    },
    // SW-060: attended-operator provisioning. These only forward to the C06 composition owner, which validates and persists; nothing here decides policy.
    provisionOperation: async (a) => {
      const p = provisioned();
      const t0 = Date.now();
      if (!p) { diag.warn('PROVISIONING', 'provision', 'PROVISION_NOT_AVAILABLE', { outcome: 'REFUSED' }); throw new Error('NOT_AVAILABLE'); }
      try {
        const r = await p.provisionOperation(a);
        diag.info('PROVISIONING', 'provision', 'PROVISIONED', { outcome: 'OK', elapsedMs: Date.now() - t0, meta: { pluginId: a.pluginId, operationId: a.operationId, profileId: a.profileId, exeSha256: r.executableSha256 } });
        return r;
      } catch (e) {
        const code = e instanceof Error ? /^[A-Z][A-Z0-9_]{2,60}/.exec(e.message)?.[0] ?? 'ACTION_FAILED' : 'ACTION_FAILED';
        diag.warn('PROVISIONING', 'provision', code, { outcome: 'FAILED', elapsedMs: Date.now() - t0, meta: { pluginId: a.pluginId, operationId: a.operationId, profileId: a.profileId } });
        throw e;
      }
    },
    listProvisioned: () => provisioned()?.listProvisioned() ?? [],
    disableProvisioned: (pluginId, operationId) => {
      const ok = provisioned()?.disableProvisioned(pluginId, operationId) ?? false;
      diag.info('PROVISIONING', 'disable', ok ? 'PROVISION_DISABLED' : 'PROVISION_DISABLE_NOT_FOUND', { outcome: ok ? 'OK' : 'REFUSED', meta: { pluginId, operationId } });
      return ok;
    },
  };
}

export async function startSecureDaemon(options: SecureDaemonOptions): Promise<SecureDaemon> {
  const root = verifyProjectRoot(options?.projectRoot);
  const port = options.port === undefined ? 0 : options.port;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new SecureStartupError('PORT_INVALID');
  const gatewayPort = options.gateway?.port ?? 0;
  if (!Number.isInteger(gatewayPort) || gatewayPort < 0 || gatewayPort > 65535) throw new SecureStartupError('PORT_INVALID');
  const consoleOpts = options.operatorConsole;
  if (consoleOpts !== undefined && (typeof consoleOpts?.input?.on !== 'function' || typeof consoleOpts?.output?.write !== 'function')) {
    throw new SecureStartupError('OPERATOR_CONSOLE_INVALID');
  }
  const dataDir = prepareDataRoot(root, options.dataRoot); // verified private BEFORE SQLite is opened or a port is bound
  const installedGateway = options.gateway === undefined ? await loadInstalledGateway(dataDir) : undefined;
  const gatewayConfig = options.gateway ?? installedGateway;
  const publishRuntime = options.publishRuntime === true || installedGateway !== undefined;
  const instanceId = `inst-run.${randomBytes(12).toString('hex')}`;
  const releaseLock = publishRuntime ? acquireInstanceLock(dataDir, instanceId) : () => undefined;
  // SW-062: the diagnostic log lives in <private data root>/logs (created after the root passed its checks, so it inherits the private DACL).
  const diag = new DiagnosticLog({ dir: join(dataDir, DIAG_LOG_DIR_NAME), ...(options.diagnosticLogMaxBytes !== undefined ? { maxBytes: options.diagnosticLogMaxBytes } : {}), minLevel: options.diagnosticMinLevel ?? 'INFO' });
  diag.info('DAEMON', 'startup', 'DAEMON_STARTING', { outcome: 'STARTED' });
  let catalog: OperationCatalog;
  try {
    catalog = options.operationCatalog ?? createOperationCatalog();
    if (typeof catalog?.resolve !== 'function') throw new Error('bad catalog');
  } catch {
    releaseLock();
    throw new SecureStartupError('CATALOG_INVALID');
  }

  let ledger: SqliteLedger;
  try {
    ledger = new SqliteLedger(join(dataDir, SECURE_DB_FILE_NAME)); // reopens and migrates; never resets
  } catch {
    releaseLock();
    throw new SecureStartupError('LEDGER_OPEN_FAILED');
  }
  try {
    verifyPrivateDataFiles(dataDir); // database, WAL and SHM as created
  } catch {
    ledger.close();
    releaseLock();
    throw new SecureStartupError('PRODUCTION_DB_CONFIDENTIALITY_NOT_VERIFIED');
  }
  const now = options.now ?? Date.now;
  let app: FastifyInstance | undefined;
  let gatewayApp: FastifyInstance | undefined;
  let remoteCli:RemoteCliExecution|undefined;
  let tunnel: TunnelHandle | undefined;
  let operator: OperatorConsole | undefined;
  try {
    let consoleRef: OperatorConsole | undefined;
    let provisionedRef: ProvisionedExecution | undefined; // set after the owners exist; a static catalog entry always wins over a provisioned one
    const resolveOperation: OperationEffectResolver = (op) => catalog.resolve(op) ?? provisionedRef?.resolve(op);
    const authority = new PairedAuthority({
      ledger,
      now,
      resolveVerifiedOperationEffect: resolveOperation,
      onPairingCompleted: (r) => consoleRef?.notify(`NOTICE paired principal-id=${r.principalId} extension-id=${r.origin.slice('chrome-extension://'.length)}`),
    });
    const projectId = options.approvedProject ? ensureApprovedProject(authority, ledger, options.approvedProject) : undefined;
    if (consoleOpts) {
      operator = createOperatorConsole({
        input: consoleOpts.input,
        output: consoleOpts.output,
        allowInjectedTestStreams: consoleOpts.allowInjectedTestStreams === true,
        actions: createOperatorActions({ authority, ledger, resolve: resolveOperation, projectId, now, provisioned: () => provisionedRef, diag }),
      });
      consoleRef = operator;
    }
    const coordinator = new DurableIntentCoordinator(ledger, now, authority);
    const recovered = coordinator.recoverOnStartup(); // exactly once, before any request is accepted
    if (recovered > 0) diag.warn('RUN', 'startup.recover', 'RUNS_MARKED_UNKNOWN', { outcome: 'OK', meta: { count: recovered } });
    // SW-060: with no injected test seam, execution comes ONLY from operator-provisioned, re-verified ledger rows (none = launches nothing).
    const telemetry = new ExecutionTelemetry(ledger, now); // SW-068: one evidence recorder for provisioning, execution and the workflow view
    if (!options.createRunLauncher) provisionedRef = await createProvisionedExecution({ ledger, authority, coordinator, now, projectRoot: root,
      runtimeRoot: join(root, '.switchyard-data', 'execution', createHash('sha256').update(dataDir.toLowerCase()).digest('hex').slice(0, 24)), codingJournalRoot: join(dataDir, 'coding-journals'),
      devSmokeProfiles: options.devSmokeProfiles === true, ...(options.devSmokeProfiles && options.devMockResponsesPort ? { devMockResponsesPort: options.devMockResponsesPort } : {}),
      ...(options.syntheticTestAcceptance ? { syntheticTestAcceptance: options.syntheticTestAcceptance } : {}), telemetry });
    const rawLauncher = options.createRunLauncher ? options.createRunLauncher({ ledger, authority, coordinator, now }) : provisionedRef?.launcher;
    // SW-062: execution is observed at its single port. Process internals stay with the C06 owner; this records what was asked and what answered.
    const launcher: QueuedRunLauncher | undefined = rawLauncher === undefined ? undefined : {
      launch: (principalId, runId) => { diag.info('RUN', 'execute.launch', 'EXECUTION_LAUNCH_REQUESTED', { outcome: 'STARTED', meta: { runId } }); rawLauncher.launch(principalId, runId); },
      cancel: async (principalId, runId) => {
        const r = await rawLauncher.cancel(principalId, runId);
        diag.info('RUN', 'execute.cancel', `EXECUTION_CANCEL_${r}`, { outcome: r === 'REQUESTED' ? 'OK' : 'REFUSED', meta: { runId } });
        return r;
      },
    };
    if (launcher !== undefined && (typeof launcher.launch !== 'function' || typeof launcher.cancel !== 'function')) throw new SecureStartupError('CATALOG_INVALID');
    // SW-062: the durable workflow. The capture data key is created/unsealed with DPAPI only when the first capture is stored or read.
    const workflow = new WorkflowService(ledger, authority, coordinator, lazySealer(dataDir, options.dpapi ?? windowsDpapi), now, telemetry, (pluginId, operationId) => {
      const op = provisionedRef?.listProvisioned().find(o => o.pluginId === pluginId && o.operationId === operationId && o.enabled);
      return op ? reviewedTaskPresentation(op.profileId) : undefined;
    });
    const installedCli = new InstalledCliRegistrations(ledger, gatewayConfig && 'registry' in gatewayConfig ? gatewayConfig.registry : undefined, root);
    const installedRegistry = installedCli.registry;
    await installedCli.recover();
    remoteCli=new RemoteCliExecution({checkLauncher:()=>checkInstalledCliLauncher(root),ledger,installed:installedCli,projectRoot:root,dataRoot:dataDir,telemetry,executorFactory:createInstalledCliExecutorFactory({projectRoot:root,dataRoot:dataDir,ledger,telemetry,now}),remoteIssuer:gatewayConfig?.verifier?.issuer,connection:()=>({gateway:gatewayApp?.server.listening?'CONNECTED':'DISCONNECTED',gatewayEvidence:'LOCAL_LISTENER_ONLY',tunnel:tunnel?.snapshot()??{state:'OFFLINE',delivery:'NOT_VERIFIED',poll:'NOT_VERIFIED'},delivery:'NOT_VERIFIED',oauth:'NOT_VERIFIED'}),now});
    app = createDaemonApp({ mode: 'secure', dependencies: { authority, coordinator, ledger, diag, workflow, installedCli, remoteCli, ...(provisionedRef ? { codingWorkflow: () => provisionedRef!.codingWorkflow() } : {}), ...(launcher ? { launcher } : {}), ...(options.promptCapBytes ? { promptCapBytes: options.promptCapBytes } : provisionedRef ? { promptCapBytes: provisionedRef.promptCapBytes } : {}) } });
    await app.listen({ host: '127.0.0.1', port });
    let gatewayHandle: SecureDaemon['gateway'];
    if (gatewayConfig) {
      const config = gatewayConfig;
      const gatewayCatalog = createGatewayCatalog(installedRegistry, 'reviews' in config ? config.reviews ?? [] : [], installedCli);
      gatewayApp = createDaemonApp({ mode: 'gateway', dependencies: { authority, ledger, now, diag, verifier: config.verifier, catalog: gatewayCatalog, execution:config.resourceMetadata?.scopes_supported.some(s=>s==='centcom:run_read'||s==='centcom:run_action')?remoteCli:undefined, allowedOrigins: 'allowedOrigins' in config ? config.allowedOrigins : undefined, resourceMetadata:config.resourceMetadata } });
      await gatewayApp.listen({ host: '127.0.0.1', port: gatewayPort });
      const address = gatewayApp.server.address();
      if (!address || typeof address !== 'object') throw new SecureStartupError('LISTEN_FAILED');
      gatewayHandle = { port: address.port, url: `http://127.0.0.1:${address.port}`, app: gatewayApp };
      if(installedGateway?.tunnel.enabled){
        const browserAddress=app.server.address();if(!browserAddress||typeof browserAddress!=='object')throw new SecureStartupError('LISTEN_FAILED');
        tunnel=await startTunnelLifecycle({projectRoot:root,dataRoot:dataDir,gatewayPort:address.port,browserPort:browserAddress.port,tunnelId:installedGateway.tunnel.tunnelId,issuerOrigin:new URL(installedGateway.verifier.issuer).origin,diag,telemetry});
      }
    }
    const addr = app.server.address();
    const boundPort = addr && typeof addr === 'object' ? addr.port : port;
    const server = app;
    const runtimeFile = join(dataDir, RUNTIME_DIR_NAME, RUNTIME_RECORD_FILE);
    if (publishRuntime) {
      // Atomic replace: a reader never sees a half-written record.
      const tmp = `${runtimeFile}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify({ schemaVersion: 1, port: boundPort, pid: process.pid, instanceId, startedAt: new Date().toISOString(), ...(gatewayHandle?{gatewayPort:gatewayHandle.port}:{}), tunnelConfigured:!!tunnel }));
      renameSync(tmp, runtimeFile);
    }
    diag.info('DAEMON', 'startup', 'DAEMON_LISTENING', { outcome: 'OK', meta: { port: boundPort, recovered, published: options.publishRuntime === true } });
    let closed = false;
    const provisionedHandle = provisionedRef;
    return {
      ...(gatewayHandle ? { gateway: gatewayHandle } : {}),
      port: boundPort,
      url: `http://127.0.0.1:${boundPort}`,
      app: server,
      authority,
      diag,
      operator,
      recovered,
      workflow,
      ledger,
      instanceId,
      ...(provisionedHandle ? { provisionedActions: { provisionOperation: (a) => provisionedHandle.provisionOperation(a), listProvisioned: () => provisionedHandle.listProvisioned(), disableProvisioned: (p, o) => provisionedHandle.disableProvisioned(p, o) } } : {}),
      ...(provisionedRef ? { provisioned: { enabled: provisionedRef.enabledAtStartup, invalidated: provisionedRef.invalidatedAtStartup } } : {}),
      close: async () => {
        if (closed) return;
        closed = true;
        diag.info('DAEMON','shutdown','DAEMON_STOPPING',{outcome:'STARTED'});
        await tunnel?.close();
        await remoteCli?.close(); // stop remote ingress before closing gateway/ledger
        await provisionedRef?.close?.();
        operator?.close();
        try { await gatewayApp?.close(); } finally { try { await server.close(); } finally {
          ledger.close();
            if (publishRuntime) {
            try { const cur = JSON.parse(readFileSync(runtimeFile, 'utf8')) as { instanceId?: unknown }; if (cur.instanceId === instanceId) rmSync(runtimeFile, { force: true }); } catch { /* gone */ }
          }
          releaseLock();
          diag.info('DAEMON','shutdown','DAEMON_STOPPED',{outcome:'OK'});
        } }
      },
    };
  } catch (e) {
    await tunnel?.close();
    operator?.close();
    try { await gatewayApp?.close(); } catch { /* partial startup */ }
    try { await app?.close(); } catch { /* not listening */ }
    ledger.close();
    releaseLock();
    throw e instanceof SecureStartupError ? e : new SecureStartupError('LISTEN_FAILED');
  }
}
