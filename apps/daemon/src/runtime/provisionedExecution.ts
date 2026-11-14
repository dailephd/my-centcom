import {createGenericFiniteCommandDriver} from '../plugins/drivers/genericFiniteCommandDriver.js';
import type {InstalledCliExecutorFactory} from '../runs/remoteCliExecution.js';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createFiniteCliDriver } from '../plugins/drivers/finiteCliDriver.js';
import { createOperationCatalog, type OperationCatalog } from '../plugins/registry/operationCatalog.js';
import { createOperationCatalogFromRegistry } from '../plugins/registry/registryOperationCatalog.js';
import { createVerifiedCapabilityRegistry, type VerifiedCapabilityRegistry } from '../plugins/registry/verifiedCapabilityRegistry.js';
import type { PairedAuthority } from '../projects/pairedAuthority.js';
import { RunExecutor } from '../runs/runExecutor.js';
import type { DurableIntentCoordinator } from '../runs/durableIntentCoordinator.js';
import type { SqliteLedger } from '../storage/sqliteLedger.js';
import type { QueuedRunLauncher } from '../transports/http/secureRoutes.js';
import { createGitObserver, type GitObserver } from '../context/gitObservation.js';
import { createProjectReadIssuer, PROJECT_READ_SWEEP_INTERVAL_MS, type ProjectReadIssuer } from '../context/projectReadIssuer.js';
import { assessProjectReadAudit } from '../context/projectReadService.js';
import { CODEX_MCP_ONLY_MODEL, codexProjectReadMcpArgs, type CodexProjectReadMcp } from '../plugins/drivers/codexMcpConfig.js';
import { PROJECT_READ_AUDIT_SUBDIR, PROJECT_READ_ENV_CAPABILITY } from '@my-centcom/contracts';
import { redactText } from './evidenceRedaction.js';
import { createWindowsJobSupervisor, type WindowsJobSupervisor } from './windows/windowsJobSupervisor.js';
import { ExecutionTelemetry } from '../storage/executionTelemetry.js';
import { CodingWorkflowService } from '../runs/codingWorkflowService.js';
import { CodingAuthority } from '../projects/codingAuthority.js';
import { createGitEvidence } from '../context/gitEvidence.js';
import { createMxcTestExecutor } from './mxcExecution.js';
import { syntheticSourceFingerprint } from './mxcIntegrity.js';
import { modelExecutionReadiness } from './modelExecutionPolicy.js';
import { TrustedCliConsent, isTrustedProposalRun } from '../projects/trustedCliConsent.js';
import { REVIEWED_CA_BUNDLES, stagedCaFileOf, verifyCaBundleFile } from './trustedCaBundle.js';
import { REVIEWED_AGENT_BUILDS, grantRestrictedReadOnly, stageMcpOnlyModelCatalog, stageProjectReadAdapter, stagedDirOf, stagedEntrypointOf, verifyTree } from './trustedAgentStaging.js';

/**
 * C06 PRODUCTION COMPOSITION OF OPERATOR-PROVISIONED EXECUTION (SW-060).
 *
 * This is the one place where persisted operator configuration becomes a runnable capability. It is reachable ONLY from trusted startup (the
 * attended operator console and the ledger rows it wrote). There is no HTTP, message, page, environment or command-line path into it.
 *
 * What an operator can provision is deliberately NOT a command line. The operator names (plugin id, operation id, one REVIEWED PROFILE, an absolute
 * executable and at most one pinned code input). The argument template, stdin transport, timeout, output bounds, effect class (always 'read') and
 * restricted-identity supervision come from the reviewed profile in this file. A profile never contains a prompt placeholder: the approved prompt travels
 * on stdin only. Nothing is templated through a shell; there is no environment injection.
 *
 * Trust model: a persisted row is DATA. At every start the executable and code inputs are re-read and re-hashed through the C04 registry and compared with the
 * digest the operator saw; any difference disables the row permanently (never re-enabled automatically) and nothing is launched for it. Every launch re-checks
 * again (registry revalidation inside the driver), then runs under the SW-050 RESTRICTED_LOW_INTEGRITY Job supervisor. This is path-ACL confinement with known
 * limits; nothing here claims OS-enforced isolation or filesystem write confinement.
 */

/** Trusted composition values a profile may need at argument-build time. Never request, environment or command-line input. */
export interface ProfileContext {
  readonly mcp?: CodexProjectReadMcp;
  /** DEV harness only (profiles offered solely with devSmokeProfiles): the loopback port of the scripted non-model endpoint, injected by the test composition. */
  readonly devMockResponsesPort?: number;
}

export interface ReviewedProfile {
  readonly scriptedModelOnly?: boolean;
  readonly id: string;
  readonly description: string;
  /** Required executable file name (case-insensitive). */
  readonly executableName: string;
  /** Exactly this many pinned code inputs (interpreter scripts). */
  readonly codeInputs: 0 | 1;
  readonly buildArgs: (codeInputs: readonly string[], ctx?: ProfileContext) => readonly string[];
  readonly timeoutMs: number;
  /**
   * SW-061: the CLI keeps per-user state (configuration, sign-in). It must NEVER see the real user profile, so it is given a disposable, task-owned,
   * Low-integrity HOME-like set of directories under the daemon's child scratch area instead. The state starts EMPTY (no sign-in); how it would be
   * signed in is a separate user decision. Names are fixed here, never operator input.
   */
  readonly agentHome?: Readonly<Record<string, string>>;
  /**
   * SW-067: the id of a REVIEWED_AGENT_BUILDS entry. When set, the operator's executable must be the entrypoint of that build staged under
   * <project>/.switchyard-data/agents/<id>/ and the WHOLE staged tree must match the reviewed file list at provisioning, at every start and right before every launch.
   */
  readonly stagedBuild?: string;
  /**
   * SW-069: the id of a REVIEWED_CA_BUNDLES entry. The staged, digest-pinned PEM is handed to the CLI as CODEX_CA_CERTIFICATE through the host's trusted environment (a fixed, reviewed
   * value; never operator input, never inherited from the user's environment). Verified at provisioning, at start and before every launch; the host re-hashes it before every run.
   * Requires agentHome (the trusted environment).
   */
  readonly caBundle?: string;
  /**
   * SW-074: the profile registers the read-only project MCP server (provider-specific Codex configuration in codexMcpConfig.ts). A capability is issued per run from the
   * AUTHORIZED invocation, handed to the child only through the host's trusted per-run environment, and revoked when the run settles. Requires agentHome and the staged adapter.
   */
  readonly projectReadMcp?: boolean;
}

/**
 * PRODUCTION profiles. Adding one is a code review, never a configuration value. Only these are offered by a normal start.
 */
export const PRODUCTION_PROFILES: Readonly<Record<string, ReviewedProfile>> = Object.freeze({
  // Installed Codex CLI, read-only, prompt on stdin. Its behaviour under the restricted identity with a real model is NOT verified (REAL_MODEL_NOT_VERIFIED).
  'codex-exec-readonly-stdin': {
    id: 'codex-exec-readonly-stdin',
    description: 'installed codex.exe exec --json --ephemeral --sandbox read-only; prompt on stdin',
    executableName: 'codex.exe',
    codeInputs: 0,
    // SW-067: the sign-in must live in the isolated CODEX_HOME as a file (the default 'auto' may use the user's Windows credential store, which the restricted identity cannot reach and which would not be isolated).
    buildArgs: (_code, ctx) => ['exec', '--json', '--ephemeral', '--sandbox', 'read-only', '--skip-git-repo-check', '-c', 'cli_auth_credentials_store=file', ...(ctx?.mcp ? codexProjectReadMcpArgs(ctx.mcp) : [])],
    projectReadMcp: true,
    timeoutMs: 120_000,
    agentHome: { CODEX_HOME: 'codex', LOCALAPPDATA: 'local', APPDATA: 'roaming' },
    stagedBuild: 'codex-0.167.0-win32-x64',
    caBundle: 'mozilla-node-v24.20.0-win-x64',
  },
});

/**
 * DEV SMOKE profiles (SW-061): benign, non-network reference implementations (node.exe running ONE pinned script that speaks the JSONL frame shapes). They exist so the
 * whole pipeline can be exercised without any agent or model. They are NOT offered by a normal start; they are available only when trusted startup is told so
 * explicitly (devSmokeProfiles), and every start with that mode on announces it. A row that uses one is invalidated at the next start without the mode.
 */
export const DEV_SMOKE_PROFILES: Readonly<Record<string, ReviewedProfile>> = Object.freeze({
  // Benign reference implementation: Node running ONE pinned script that speaks the documented JSONL frame shapes. Used for unattended engineering tests.
  'reference-script-stdin': {
    id: 'reference-script-stdin',
    description: 'node.exe running one pinned script; prompt on stdin; JSONL frames',
    executableName: 'node.exe',
    codeInputs: 1,
    buildArgs: (code) => ['--preserve-symlinks', '--preserve-symlinks-main', code[0], 'exec', '--json', '--mode', 'stdin-echo'],
    timeoutMs: 40_000,
  },
  // SW-069: the benign reference with the SAME trusted environment (isolated home + pinned CA bundle) as the Codex profile, so the effective environment and file access of the
  // restricted identity can be verified through the real production path without any agent or model.
  'reference-script-agent-env': {
    id: 'reference-script-agent-env',
    description: 'node.exe running one pinned script with the Codex-style isolated home and pinned CA bundle; prompt on stdin; JSONL frames',
    executableName: 'node.exe',
    codeInputs: 1,
    buildArgs: (code) => ['--preserve-symlinks', '--preserve-symlinks-main', code[0], 'exec', '--json', '--mode', 'stdin-echo'],
    timeoutMs: 40_000,
    agentHome: { CODEX_HOME: 'codex', LOCALAPPDATA: 'local', APPDATA: 'roaming' },
    caBundle: 'mozilla-node-v24.20.0-win-x64',
  },
  // SW-074 NON-MODEL harness profile: the production Codex arguments PLUS a loopback-only scripted "Responses" endpoint (tests/fixtures/sw074MockResponsesServer.mjs) in place of the
  // real model provider. It lets the real Codex binary, the restricted identity, the MCP configuration and the capability lifecycle be exercised end to end WITHOUT any model call,
  // credential or outside network. The port comes from the test process's own environment at build time and must be a bare loopback port; never offered by a normal start.
  'codex-exec-mock-provider-mcp-stdin': {
    scriptedModelOnly: true,
    id: 'codex-exec-mock-provider-mcp-stdin',
    description: 'installed codex.exe exec against a scripted loopback endpoint (no model) with the project-read MCP server; prompt on stdin',
    executableName: 'codex.exe',
    codeInputs: 0,
    buildArgs: (_code, ctx) => {
      const port = ctx?.devMockResponsesPort;
      if (typeof port !== 'number' || !Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('MOCK_PORT_MISSING');
      return ['exec', '--json', '--ephemeral', '--sandbox', 'read-only', '--skip-git-repo-check', '-c', 'cli_auth_credentials_store=file',
        '-c', 'model_provider="mock"', '-c', 'model_providers.mock.name="mock"', '-c', `model_providers.mock.base_url="http://127.0.0.1:${port}/v1"`, '-c', 'model_providers.mock.wire_api="responses"',
        ...(ctx?.mcp ? codexProjectReadMcpArgs(ctx.mcp) : [])];
    },
    timeoutMs: 120_000,
    agentHome: { CODEX_HOME: 'codex', LOCALAPPDATA: 'local', APPDATA: 'roaming' },
    stagedBuild: 'codex-0.167.0-win32-x64',
    caBundle: 'mozilla-node-v24.20.0-win-x64',
    projectReadMcp: true,
  },
  // Benign reference: same pinned-script shape, but the script stays alive and never reads stdin, so cancellation, timeout and crash behaviour can be tested.
  'reference-script-stall': {
    id: 'reference-script-stall',
    description: 'node.exe running one pinned script that stalls; used to exercise cancel, timeout and crash recovery',
    executableName: 'node.exe',
    codeInputs: 1,
    buildArgs: (code) => ['--preserve-symlinks', '--preserve-symlinks-main', code[0], 'exec', '--json', '--mode', 'stdin-stall'],
    timeoutMs: 40_000,
  },
});

/** Every reviewed profile (the union). Use profilesFor() to know which are ACTIVE for a given start. */
export const REVIEWED_PROFILES: Readonly<Record<string, ReviewedProfile>> = Object.freeze({ ...PRODUCTION_PROFILES, ...DEV_SMOKE_PROFILES });
export const profilesFor = (devSmokeProfiles: boolean): Readonly<Record<string, ReviewedProfile>> => (devSmokeProfiles ? REVIEWED_PROFILES : PRODUCTION_PROFILES);

export type ProvisionErrorCode =
  | 'PROFILE_UNKNOWN' | 'ARGUMENT_INVALID' | 'ALREADY_PROVISIONED' | 'EXECUTABLE_REFUSED' | 'HELPER_UNAVAILABLE' | 'GIT_UNAVAILABLE'
  | 'TELEMETRY_UNAVAILABLE' | 'MCP_SERVER_UNAVAILABLE' | 'CA_BUNDLE_INVALID' | 'CHILD_TEMP_UNAVAILABLE' | 'REGISTRATION_REFUSED' | 'PERSIST_FAILED' | 'NOT_FOUND';

export class ProvisionError extends Error {
  constructor(public readonly code: ProvisionErrorCode) {
    super(code);
    this.name = 'ProvisionError';
  }
}

export interface ProvisionActions {
  provisionOperation(a: { pluginId: string; operationId: string; profileId: string; executablePath: string; codeInputPath?: string }): Promise<{ executableSha256: string; manifestFingerprint: string }>;
  listProvisioned(): ReadonlyArray<{ pluginId: string; operationId: string; profileId: string; enabled: boolean; executableSha256: string; disabledReason: string | null }>;
  disableProvisioned(pluginId: string, operationId: string): boolean;
}

export interface ProvisionedExecution extends ProvisionActions {
  close?(): Promise<void>;
  codingWorkflow(): Promise<CodingWorkflowService>;
  /** Resolves operations that are provisioned, verified and enabled RIGHT NOW. Plugged into C03 next to the static catalog. */
  readonly resolve: OperationCatalog['resolve'];
  readonly launcher: QueuedRunLauncher;
  promptCapBytes(pluginId: string, operationId: string): number;
  /** Rows that failed re-verification at startup (already disabled in the ledger). */
  readonly invalidatedAtStartup: readonly string[];
  readonly enabledAtStartup: number;
}

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const WIN = process.platform === 'win32';
const sysRoot = (): string => process.env.SystemRoot ?? 'C:\\Windows';

/** Presentation of reviewed capabilities only; a label never authorizes execution. */
export function reviewedTaskPresentation(profileId: string): {agentLabel:string;coding:boolean;strictReady?:boolean} | undefined {
  const profile = REVIEWED_PROFILES[profileId];
  return profile ? { agentLabel: profile.projectReadMcp ? (profile.scriptedModelOnly ? 'Scripted CLI (test only)' : 'Codex CLI') : 'Reference CLI (test only)', coding: profile.projectReadMcp === true, ...(profile.projectReadMcp && !profile.scriptedModelOnly ? {strictReady:modelExecutionReadiness().ready} : {}) } : undefined;
}

function manifestFor(profile: ReviewedProfile, pluginId: string, operationId: string, codeInputs: readonly string[], ctx?: ProfileContext): string {
  return JSON.stringify({
    schemaVersion: 1, id: pluginId, kind: 'agent', name: pluginId, version: '0.0.0-provisioned', description: `operator provisioned (${profile.id})`, state: 'registered',
    operations: {
      [operationId]: {
        id: operationId, name: operationId, description: profile.description, effectClass: 'read', inputSchema: {},
        executablePolicy: { executable: profile.executableName, args: [...profile.buildArgs(codeInputs, ctx)], allowShell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] },
        timeoutMs: profile.timeoutMs, outputBounds: { maxOutputBytes: 65536 }, projectCwdRequired: true, inputTransport: { kind: 'stdin_utf8', maxBytes: 32768 },
      },
    },
  });
}

/**
 * Git for the C07 observation is found ONLY at the standard install locations under Program Files; PATH is never searched (so a hostile PATH entry cannot
 * substitute the binary). Absent Git is a clear provisioning error, not a fallback.
 */
export function findGit(): string {
  const drive = process.env.SystemDrive && /^[A-Za-z]:$/.test(process.env.SystemDrive) ? process.env.SystemDrive : 'C:';
  const roots = [process.env.ProgramFiles, process.env.ProgramW6432, `${drive}\\Program Files`].filter((r): r is string => typeof r === 'string' && isAbsolute(r));
  for (const r of roots) {
    for (const rel of [['Git', 'cmd', 'git.exe'], ['Git', 'mingw64', 'bin', 'git.exe']]) {
      const p = join(r, ...rel);
      try { if (existsSync(p) && lstatSync(p).isFile() && !lstatSync(p).isSymbolicLink()) return realpathSync.native(p); } catch { /* try the next location */ }
    }
  }
  throw new ProvisionError('GIT_UNAVAILABLE');
}

export async function createProvisionedExecution(owners: {
  ledger: SqliteLedger; authority: PairedAuthority; coordinator: DurableIntentCoordinator; now: () => number; projectRoot: string;
  /** SW-061: offer the benign DEV_SMOKE_PROFILES. Default false. */
  devSmokeProfiles?: boolean;
  /** SW-068: the execution evidence recorder shared with the rest of the daemon. Created here when absent. */
  telemetry?: ExecutionTelemetry;
  /** SW-074: the run-scoped project-read capability issuer; created from the ledger and authority when absent. */
  projectRead?: ProjectReadIssuer;
  /** Daemon-instance runtime namespace; trusted bootstrap derives it from its private data root. */
  runtimeRoot?: string;
  codingJournalRoot?: string;
  /** SW-074 DEV harness only (honored solely together with devSmokeProfiles): the loopback port of the scripted non-model endpoint for the mock-provider profile. */
  devMockResponsesPort?: number;
  /** Trusted offline test composition only: exact disposable source manifest.
   * Dev flags alone never enable TEST. Not accepted from HTTP or environment. */
  syntheticTestAcceptance?: { sourceRoot: string; sourceSha256: string };
}): Promise<ProvisionedExecution> {
  const { ledger, authority, now, projectRoot } = owners;
  const trustedCliConsent = new TrustedCliConsent(ledger, now);
  const runtimeRoot = owners.runtimeRoot ?? join(projectRoot, '.switchyard-data');
  const active = profilesFor(owners.devSmokeProfiles === true);
  const telemetry = owners.telemetry ?? new ExecutionTelemetry(ledger, now);
  void owners.coordinator;
  const registry: VerifiedCapabilityRegistry = createVerifiedCapabilityRegistry({ now });
  let catalog: OperationCatalog = createOperationCatalog();
  const selections: Array<{ pluginId: string; operationId: string }> = [];
  const executors = new Map<string, RunExecutor>();
  const retired = new Map<string, RunExecutor>(); // disabled plugins keep their executor ONLY so an in-flight run can still be cancelled
  const inflight = new Set<Promise<unknown>>();
  let supervisor: WindowsJobSupervisor | undefined;
  let mxcSupervisor: WindowsJobSupervisor | undefined;
  let git: GitObserver | undefined;
  let childTemp: string | undefined;
  const invalidated: string[] = [];
  // An operator disable takes effect IMMEDIATELY and synchronously, before the (asynchronous, re-hashing) catalog rebuild finishes.
  const disabledNow = new Set<string>();
  const keyOf = (pluginId: string, operationId: string): string => JSON.stringify([pluginId, operationId]);

  // ---- SW-074 project-read MCP: the reviewed adapter closure, the capability issuer and the per-run evidence hook ------------------------------------------------------
  let issuerInst: ProjectReadIssuer | undefined;
  const issuer = (): ProjectReadIssuer => {
    if (!issuerInst) {
      const grantsDir = join(runtimeRoot, 'mcp-grants');
      if (owners.projectRead === undefined) {
        mkdirSync(grantsDir, { recursive: true });
        if (lstatSync(grantsDir).isSymbolicLink()) throw new ProvisionError('MCP_SERVER_UNAVAILABLE');
        grantRestrictedReadOnly(realpathSync.native(grantsDir)); // read-only for the agent identity: it can never write, replace or extend a capability
      }
      const viewsRoot = join(runtimeRoot, 'project-views');
      if (owners.projectRead === undefined) { mkdirSync(viewsRoot, { recursive: true }); if (lstatSync(viewsRoot).isSymbolicLink()) throw new ProvisionError('MCP_SERVER_UNAVAILABLE'); grantRestrictedReadOnly(realpathSync.native(viewsRoot)); } // read+execute only, inherited by each new view
      issuerInst = owners.projectRead ?? createProjectReadIssuer({ ledger, authority, grantsDir, now, viewsRoot: realpathSync.native(viewsRoot) });
      const t = setInterval(() => { try { issuerInst?.sweep(); } catch { /* the next sweep retries; every request also re-verifies the descriptor */ } }, PROJECT_READ_SWEEP_INTERVAL_MS);
      if (typeof t.unref === 'function') t.unref();
    }
    return issuerInst;
  };
  interface McpLayout { cfg: CodexProjectReadMcp; closure: ReadonlyArray<{ path: string; sha256: string }> }
  function mcpLayout(stagedBuild: string | undefined): McpLayout {
    try {
      const build = stagedBuild !== undefined ? REVIEWED_AGENT_BUILDS[stagedBuild] : undefined;
      if (!build) throw new Error('no reviewed build');
      const node = realpathSync.native(process.execPath);
      const staged = stageProjectReadAdapter(projectRoot); // digest-named, read+execute only for the restricted identity, never repaired if it differs
      if (!lstatSync(staged.serverScript).isFile() || !lstatSync(node).isFile()) throw new Error('not a file');
      const catalog = stageMcpOnlyModelCatalog(projectRoot, realpathSync.native(stagedEntrypointOf(join(projectRoot, '.switchyard-data', 'agents'), build)), CODEX_MCP_ONLY_MODEL);
      return { cfg: { nodeExecutable: node, serverScript: realpathSync.native(staged.serverScript), modelCatalog: realpathSync.native(catalog.path), proposeTool: true }, closure: [...staged.files, catalog] };
    } catch { throw new ProvisionError('MCP_SERVER_UNAVAILABLE'); }
  }
  const mcpRuns = new Map<string, { capabilityId: string; auditDir: string; view?: { viewId: string; root: string; files: number; bytes: number; manifestSha256: string; omitted: Record<string, number> } }>();
  const viewChecks = new Map<string, { ok: boolean; problems: readonly string[]; files: number; viewId: string; manifestSha256: string }>();
  /** Content-free MCP evidence: verified reads and refusals from the hash-chained audit, appended to the run's durable execution evidence. */
  function recordMcpEvidence(runId: string): void {
    const m = mcpRuns.get(runId);
    mcpRuns.delete(runId);
    if (!m) return;
    const note = (data: string): void => { try { ledger.appendExecutionEvidence(runId, { ts: iso(), kind: 'NOTE', data: data.slice(0, 1000), truncated: data.length > 1000 }); } catch { /* degraded evidence is reported by the caller's finish */ } };
    const vc = viewChecks.get(runId); viewChecks.delete(runId);
    if (m.view) note(`PROJECT_VIEW view=${m.view.viewId} files=${m.view.files} bytes=${m.view.bytes} manifest=${m.view.manifestSha256.slice(0, 16)} omitted=${Object.entries(m.view.omitted).map(([k, v]) => `${k}:${v}`).join(',') || '-'} integrityAtRelease=${vc ? (vc.ok ? 'VERIFIED' : 'FAILED:' + vc.problems.slice(0, 3).join('|')) : 'NOT_CHECKED'} removed=true`);
    let text = '';
    try { text = readFileSync(join(m.auditDir, `${m.capabilityId}.audit.jsonl`), 'utf8'); } catch { note(`MCP_PROJECT_READ capability=${m.capabilityId} audit=ABSENT (no tool call reached the adapter)`); return; }
    const a = assessProjectReadAudit({ auditText: text, capabilityId: m.capabilityId });
    note(`MCP_PROJECT_READ capability=${m.capabilityId} chain=${a.chainIntact ? 'INTACT' : 'BROKEN'} records=${a.records} allowedReads=${a.allowedReads} refusals=${a.refusals} refusalCodes=${a.refusalCodes.join(',') || '-'}`);
    if (!a.chainIntact) return;
    const principalId = ledger.getRunOwnerPrincipalId(runId);
    const run = principalId ? ledger.getRunDetailForPrincipal(principalId, runId) : undefined;
    if (principalId && run && coding && new CodingAuthority({ ledger, now }).authorize({ principalId, projectId: run.projectId, runId, operation: 'PROPOSE' }).ok) {
      const imported = coding.ingestProposals({ principalId, projectId: run.projectId, runId, capabilityId: m.capabilityId, auditText: text, proposalsDir: join(childTemp!, 'mcp-proposals') });
      note(`CODING_PROPOSALS imported=${imported.ok ? imported.items.filter((i) => i.ok).length : 0} decision=${imported.ok ? 'CHECKED' : imported.code}`);
    }
    let n = 0;
    for (const line of text.split('\n').filter(Boolean)) {
      let r: Record<string, unknown>;
      try { r = JSON.parse(line) as Record<string, unknown>; } catch { break; }
      if (r.event !== 'TOOL_CALL') continue;
      if (++n > 40) { note('MCP_TOOL_CALL further calls omitted (bounded)'); break; }
      note(redactText(`MCP_TOOL_CALL seq=${String(r.seq)} tool=${String(r.tool)} decision=${String(r.decision)}${r.code ? ` code=${String(r.code)}` : ''} path=${String(r.pathDisplay ?? '-')} file=${typeof r.fileSha256 === 'string' ? r.fileSha256.slice(0, 16) : '-'} returned=${typeof r.returnedSha256 === 'string' ? r.returnedSha256.slice(0, 16) : '-'} bytes=${String(r.returnedBytes ?? '-')}`, { max: 400 }).text);
    }
  }
  const iso = (): string => new Date(now()).toISOString();
  let coding: CodingWorkflowService | undefined;
  async function codingWorkflow(): Promise<CodingWorkflowService> {
    await ensureRuntime();
    if (!coding) {
      coding = new CodingWorkflowService({ ledger, authority: new CodingAuthority({ ledger, now }), trustedCliConsent,
      git: createGitEvidence({ gitExecutablePath: findGit() }), tests: createMxcTestExecutor({ projectRoot, supervisor: mxcSupervisor!, tempBoundary: join(childTemp!, 'coding-tests'),
        ...(owners.devSmokeProfiles === true && owners.devMockResponsesPort !== undefined && owners.syntheticTestAcceptance ? { syntheticWorkspaceBoundary: join(runtimeRoot, 'coding-workspaces') } : {}) }), telemetry,
      prepareAccess: () => { /* MXC policies replace restricted-token ACL augmentation for TEST. */ },
      workspacesRoot: join(runtimeRoot, 'coding-workspaces'), journalsRoot: owners.codingJournalRoot ?? join(runtimeRoot, 'coding-journals'),
      testTempRoot: join(childTemp!, 'coding-tests'), ...(owners.devSmokeProfiles === true && owners.devMockResponsesPort !== undefined && owners.syntheticTestAcceptance ? {
        offlineDisposableProjectsRoot: join(projectRoot, '.switchyard-dev', 'cache'),
        offlineDisposableRunAllowed: (runId: string) => {
          const principal = ledger.getRunOwnerPrincipalId(runId); const run = principal ? ledger.getRunDetailForPrincipal(principal, runId) : undefined;
          const selected = run ? ledger.listProvisionedOperations().find((p) => p.pluginId === run.pluginId && p.operationId === run.operationId && p.enabled) : undefined;
          try {
            const original = run ? ledger.getProjectRoot(run.projectId) : undefined;
            return selected !== undefined && active[selected.profileId]?.scriptedModelOnly === true && original === realpathSync.native(owners.syntheticTestAcceptance!.sourceRoot)
              && syntheticSourceFingerprint(original) === owners.syntheticTestAcceptance!.sourceSha256;
          } catch { return false; }
        },
      } : {}), now });
      coding.recover(ledger.findRecoverableCodingProposals());
      coding.recoverReviewedPatches();
      coding.recoverReviewedCommits();
    }
    return coding;
  }

  async function ensureRuntime(): Promise<void> {
    if (supervisor && git && childTemp) return;
    if (!WIN) throw new ProvisionError('HELPER_UNAVAILABLE');
    try {
      // The helper is built from the tracked C# source with the pinned in-box compiler (SW-046); its digest is the one this process then pins.
      const mod = await import(pathToFileURL(join(projectRoot, 'apps', 'daemon', 'src', 'runtime', 'windows', 'buildSupervisor.mjs')).href) as {
        buildSupervisor: (o?: object) => unknown; verifyBuild: (outDir?: string, hooks?: boolean) => { helperPath: string; helperSha256: string };
      };
      let built: { helperPath: string; helperSha256: string };
      try { built = mod.verifyBuild(); } catch { mod.buildSupervisor(); built = mod.verifyBuild(); }
      supervisor = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'RESTRICTED_LOW_INTEGRITY' });
      mxcSupervisor = createWindowsJobSupervisor({ helperPath: built.helperPath, helperSha256: built.helperSha256, executionIdentity: 'CALLER_TOKEN' });
    } catch (e) {
      if (e instanceof ProvisionError) throw e;
      throw new ProvisionError('HELPER_UNAVAILABLE');
    }
    try { git = createGitObserver({ gitExecutablePath: findGit() }); } catch { throw new ProvisionError('GIT_UNAVAILABLE'); }
    try {
      // A daemon-owned scratch directory for the CHILD's TEMP: restricted-writable and Low integrity, and nothing else. It is created under the shared runtime
      // data directory (never the private ledger directory) and is the only location whose ACL this process changes.
      const dir = join(runtimeRoot, 'child-tmp');
      mkdirSync(dir, { recursive: true });
      if (lstatSync(dir).isSymbolicLink()) throw new Error('link');
      const real = realpathSync.native(dir);
      const icacls = join(sysRoot(), 'System32', 'icacls.exe');
      execFileSync(icacls, [real, '/grant', '*S-1-5-12:(OI)(CI)(M)'], { windowsHide: true, stdio: 'ignore', timeout: 30_000 });
      execFileSync(icacls, [real, '/setintegritylevel', '(OI)(CI)L'], { windowsHide: true, stdio: 'ignore', timeout: 30_000 });
      childTemp = real;
    } catch { throw new ProvisionError('CHILD_TEMP_UNAVAILABLE'); }
  }

  async function rebuildCatalog(): Promise<void> {
    catalog = selections.length === 0 ? createOperationCatalog() : await createOperationCatalogFromRegistry(registry, selections);
  }

  function attachExecutor(pluginId: string, profile: ReviewedProfile): void {
    const mcp = profile.projectReadMcp === true ? mcpLayout(profile.stagedBuild) : undefined;
    let trustedEnvironment: { containmentRoot: string; entries: Record<string, string>; files?: Record<string, { path: string; sha256: string }> } | undefined;
    const agentsRoot = join(projectRoot, '.switchyard-data', 'agents');
    const caEntry = profile.caBundle !== undefined ? REVIEWED_CA_BUNDLES[profile.caBundle] : undefined;
    if (profile.agentHome) {
      const base = join(childTemp as string, 'agent-home', pluginId);
      const entries: Record<string, string> = {};
      for (const [envName, sub] of Object.entries(profile.agentHome)) { const d = join(base, sub); mkdirSync(d, { recursive: true }); entries[envName] = realpathSync.native(d); }
      trustedEnvironment = { containmentRoot: realpathSync.native(base), entries };
      if (caEntry) trustedEnvironment.files = { CODEX_CA_CERTIFICATE: { path: realpathSync.native(stagedCaFileOf(agentsRoot, caEntry)), sha256: caEntry.pemSha256 } };
    }
    const baseDriver = createFiniteCliDriver({
      pluginId, registry, supervisor: supervisor as WindowsJobSupervisor, childTempDirectory: childTemp as string, outputProfile: 'codex-exec-jsonl-v1', enableStdinTransport: true, now,
      ...(trustedEnvironment ? { trustedEnvironment } : {}),
      ...(mcp && trustedEnvironment ? {
        runEnvironment: {
          resolve: (inv) => {
            const principalId = ledger.getRunOwnerPrincipalId(inv.runId);
            const proposeTool = principalId !== undefined && new CodingAuthority({ ledger, now }).authorize({ principalId, projectId: inv.projectId, runId: inv.runId, operation: 'PROPOSE' }).ok;
            const issued = issuer().issue({ runId: inv.runId, projectId: inv.projectId, pluginId: inv.pluginId, operationId: inv.operationId, authorizationGrantId: inv.authorizationGrantId }, { proposeTool });
            if (!issued.ok) return undefined;
            try {
              const auditDir = join(childTemp as string, PROJECT_READ_AUDIT_SUBDIR); // inherits the restricted-writable, Low-integrity child scratch ACL
              mkdirSync(auditDir, { recursive: true });
              const realAudit = realpathSync.native(auditDir);
              mcpRuns.set(inv.runId, { capabilityId: issued.capabilityId, auditDir: realAudit, ...(issued.view ? { view: { viewId: issued.view.viewId, root: issued.view.root, files: issued.view.files, bytes: issued.view.bytes, manifestSha256: issued.view.manifestSha256, omitted: { ...issued.view.omitted } } } : {}) });
              return { files: { [PROJECT_READ_ENV_CAPABILITY]: { path: issued.descriptorPath, sha256: issued.descriptorSha256 } }, ...(issued.view ? { workingDirectory: issued.view.root } : {}) };
            } catch { issuer().revoke(inv.runId); return undefined; }
          },
          release: (runId) => { try { const vv = issuer().verifyView(runId); if (vv) viewChecks.set(runId, vv); issuer().revoke(runId); } finally { recordMcpEvidence(runId); } },
        },
      } : {}),
    });
    // SW-067: a staged-tree profile re-verifies every sibling file of the vendor tree immediately before the launch decision (prepare) and again right before the
    // process is created (invoke). The registry already re-hashes the entrypoint itself on both paths.
    let driver: typeof baseDriver = baseDriver;
    if (profile.stagedBuild !== undefined || caEntry !== undefined || mcp !== undefined) {
      const build = profile.stagedBuild !== undefined ? REVIEWED_AGENT_BUILDS[profile.stagedBuild] : undefined;
      const dir = build ? stagedDirOf(agentsRoot, build.id) : undefined;
      const caFile = caEntry ? stagedCaFileOf(agentsRoot, caEntry) : undefined;
      const treeOk = (): boolean => (build && dir ? verifyTree(dir, build, { hashEntrypoint: false }).ok : true);
      // Credentials remain in the existing isolated home. Unreviewed home
      // configuration could add other MCP servers despite our reviewed flags.
      const trustedConfigOk = (): boolean => !trustedEnvironment?.entries.CODEX_HOME || !existsSync(join(trustedEnvironment.entries.CODEX_HOME, 'config.toml'));
      const mcpPinned = mcp ? mcp.closure : [];
      const mcpOk = (): boolean => { try { return mcpPinned.every((f) => createHash('sha256').update(readFileSync(f.path)).digest('hex') === f.sha256); } catch { return false; } };
      const caOk = (): boolean => (caEntry && caFile ? verifyCaBundleFile(caFile, caEntry).ok : true);
      const envNames = trustedEnvironment ? ['SystemRoot', 'TEMP', 'TMP', ...Object.keys(trustedEnvironment.entries), ...Object.keys(trustedEnvironment.files ?? {}), ...(mcp ? [PROJECT_READ_ENV_CAPABILITY] : [])].sort() : undefined;
      const ca = caEntry && caFile ? verifyCaBundleFile(caFile, caEntry) : undefined;
      const pinnedFiles = caEntry || mcp ? { ...(caEntry ? { CODEX_CA_CERTIFICATE: `sha256:${caEntry.pemSha256} certs=${caEntry.certCount} earliestNotAfter=${ca && ca.ok ? ca.earliestNotAfter : 'unknown'}` } : {}), ...(mcp ? { PROJECT_READ_MCP_ADAPTER: mcpPinned.map((f) => f.sha256.slice(0, 16)).join('+') } : {}) } : undefined;
      driver = Object.freeze({
        ...baseDriver,
        prepare: async (runId: string, operationId: string) => {
          if (isTrustedProposalRun(ledger, runId)) {
            if (!trustedCliConsent.authorize(runId)) return { ok: false as const, code: 'TRUSTED_CLI_CONSENT_REQUIRED' as const };
            if (!trustedConfigOk()) return { ok: false as const, code: 'TRUSTED_CLI_CONFIG_UNREVIEWED' as const };
          } else if (profile.projectReadMcp && !profile.scriptedModelOnly) return { ok: false as const, code: modelExecutionReadiness().code };
          if (!treeOk()) return { ok: false as const, code: 'EXECUTABLE_CHANGED' as const };
          if (!caOk()) return { ok: false as const, code: 'CA_BUNDLE_CHANGED' as never };
          if (!mcpOk()) return { ok: false as const, code: 'EXECUTABLE_CHANGED' as const };
          const r = await baseDriver.prepare(runId, operationId);
          return r.ok ? { ok: true as const, plan: Object.freeze({ ...r.plan, ...(envNames ? { environmentNames: envNames } : {}), ...(pinnedFiles ? { pinnedFiles } : {}) }) } : r;
        },
        invoke: async (request: Parameters<typeof baseDriver.invoke>[0]) => {
          if (isTrustedProposalRun(ledger, request.runId)) {
            if (!trustedCliConsent.authorize(request.runId)) throw Object.assign(new Error('TRUSTED_CLI_CONSENT_REQUIRED'), { code: 'TRUSTED_CLI_CONSENT_REQUIRED' });
            if (!trustedConfigOk()) throw Object.assign(new Error('TRUSTED_CLI_CONFIG_UNREVIEWED'), { code: 'TRUSTED_CLI_CONFIG_UNREVIEWED' });
            ledger.appendCodingEvent({ at: iso(), runId: request.runId, subjectKind: 'GRANT', subjectId: request.runId, event: 'TRUSTED_CLI_LAUNCH_AUTHORIZED', decision: 'ALLOWED', detail: { mode: 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY', identity: 'RESTRICTED_LOW_INTEGRITY', isolation: 'NOT_ISOLATED' } });
          } else if (profile.projectReadMcp && !profile.scriptedModelOnly) throw Object.assign(new Error(modelExecutionReadiness().code), { code: modelExecutionReadiness().code });
          if (!treeOk()) throw Object.assign(new Error('EXECUTABLE_CHANGED'), { code: 'EXECUTABLE_CHANGED' });
          if (!caOk()) throw Object.assign(new Error('CA_BUNDLE_CHANGED'), { code: 'CA_BUNDLE_CHANGED' });
          if (!mcpOk()) throw Object.assign(new Error('EXECUTABLE_CHANGED'), { code: 'EXECUTABLE_CHANGED' });
          return baseDriver.invoke(request);
        },
      }) as typeof baseDriver;
    }
    executors.set(pluginId, constructRunExecutor(ledger, authority, driver, git as GitObserver, now, { telemetry, requireTelemetry: true }));
  }

  type Req = { pluginId: string; operationId: string; profileId: string; executablePath: string; codeInputPath?: string };
  /** Cheap, side-effect-free validation of a request against its reviewed profile. Runs BEFORE any helper, Git or filesystem preparation. */
  function validate(a: Req): { profile: ReviewedProfile; code: string[] } {
    const profile = Object.prototype.hasOwnProperty.call(active, a.profileId) ? active[a.profileId] : undefined;
    if (!profile) throw new ProvisionError('PROFILE_UNKNOWN');
    if (!ID.test(a.pluginId) || !ID.test(a.operationId)) throw new ProvisionError('ARGUMENT_INVALID');
    const code = a.codeInputPath === undefined ? [] : [a.codeInputPath];
    if (code.length !== profile.codeInputs) throw new ProvisionError('ARGUMENT_INVALID');
    for (const p of [a.executablePath, ...code]) if (typeof p !== 'string' || !isAbsolute(p) || p.split(/[\\/]+/).includes('..')) throw new ProvisionError('ARGUMENT_INVALID');
    if (basename(a.executablePath).toLowerCase() !== profile.executableName) throw new ProvisionError('EXECUTABLE_REFUSED');
    if (profile.caBundle !== undefined) {
      const ca = REVIEWED_CA_BUNDLES[profile.caBundle];
      if (!ca || profile.agentHome === undefined || !verifyCaBundleFile(stagedCaFileOf(join(projectRoot, '.switchyard-data', 'agents'), ca), ca).ok) throw new ProvisionError('CA_BUNDLE_INVALID');
    }
    if (profile.projectReadMcp === true) { if (profile.agentHome === undefined) throw new ProvisionError('MCP_SERVER_UNAVAILABLE'); mcpLayout(profile.stagedBuild); }
    if (profile.stagedBuild !== undefined) {
      // The executable must BE the staged entrypoint of the reviewed build, and the whole staged tree must still match the reviewed list.
      const build = REVIEWED_AGENT_BUILDS[profile.stagedBuild];
      const stagingRoot = join(projectRoot, '.switchyard-data', 'agents');
      let same = false;
      try { same = realpathSync.native(a.executablePath).toLowerCase() === realpathSync.native(stagedEntrypointOf(stagingRoot, build)).toLowerCase(); } catch { same = false; }
      if (!build || !same || !verifyTree(stagedDirOf(stagingRoot, build.id), build).ok) throw new ProvisionError('EXECUTABLE_REFUSED');
    }
    return { profile, code };
  }

  /** Validates and pins one provisioning request WITHOUT persisting it. Returns the pinned digests. */
  async function pin(a: Req): Promise<{ sha: string; fingerprint: string; codeSha: string | null }> {
    const { profile, code } = validate(a);
    try {
      const rec = await registry.register({ manifestJson: manifestFor(profile, a.pluginId, a.operationId, code, { ...(profile.projectReadMcp === true ? { mcp: mcpLayout(profile.stagedBuild).cfg } : {}), ...(owners.devSmokeProfiles === true && owners.devMockResponsesPort !== undefined ? { devMockResponsesPort: owners.devMockResponsesPort } : {}) }), executablePath: a.executablePath, codeInputPaths: code });
      return { sha: rec.executable.sha256, fingerprint: rec.manifestFingerprint, codeSha: rec.codeInputsSha256 };
    } catch { throw new ProvisionError('REGISTRATION_REFUSED'); }
  }

  // ---- startup: re-verify every enabled row against the digests the operator saw -----------------------------------------------------------------
  let enabledAtStartup = 0;
  try { telemetry.purgeExpired(); } catch { /* retention is best-effort; it runs again at the next start */ }
  let telemetryOk = true;
  try { telemetry.assertWritable(); } catch { telemetryOk = false; }
  const rows = ledger.listProvisionedOperations().filter((r) => r.enabled);
  if (!telemetryOk) {
    for (const r of rows) { ledger.disableProvisionedOperation(r.pluginId, r.operationId, 'TELEMETRY_UNAVAILABLE', iso()); invalidated.push(`${r.pluginId}/${r.operationId}`); }
    rows.length = 0;
  }
  if (rows.length > 0) {
    try { await ensureRuntime(); } catch {
      for (const r of rows) { ledger.disableProvisionedOperation(r.pluginId, r.operationId, 'RUNTIME_UNAVAILABLE', iso()); invalidated.push(`${r.pluginId}/${r.operationId}`); }
      rows.length = 0;
    }
  }
  for (const r of rows) {
    const key = `${r.pluginId}/${r.operationId}`;
    try {
      const pinned = await pin({ pluginId: r.pluginId, operationId: r.operationId, profileId: r.profileId, executablePath: r.executablePath, ...(r.codeInputs[0] ? { codeInputPath: r.codeInputs[0] } : {}) });
      if (pinned.sha !== r.executableSha256 || pinned.fingerprint !== r.manifestFingerprint || pinned.codeSha !== r.codeInputsSha256) throw new ProvisionError('REGISTRATION_REFUSED');
      selections.push({ pluginId: r.pluginId, operationId: r.operationId });
      attachExecutor(r.pluginId, active[r.profileId]);
      enabledAtStartup += 1;
    } catch {
      ledger.disableProvisionedOperation(r.pluginId, r.operationId, 'RECHECK_FAILED_AT_STARTUP', iso());
      invalidated.push(key);
    }
  }
  if (selections.length > 0) await rebuildCatalog();

  return {
    close: async () => { await coding?.close(); },
    codingWorkflow,
    resolve: (op) => (op && disabledNow.has(keyOf(op.pluginId, op.operationId)) ? undefined : catalog.resolve(op)),
    invalidatedAtStartup: invalidated,
    enabledAtStartup,
    promptCapBytes: (pluginId, operationId) => {
      const rec = registry.get(pluginId);
      return rec?.operations.find((o) => o.operationId === operationId)?.inputTransport?.maxBytes ?? 16384;
    },
    async provisionOperation(a) {
      if (ledger.listProvisionedOperations().some((r) => r.pluginId === a.pluginId && r.operationId === a.operationId)) throw new ProvisionError('ALREADY_PROVISIONED');
      if (registry.get(a.pluginId)) throw new ProvisionError('ALREADY_PROVISIONED'); // the registry has no unregister: one plugin id per daemon lifetime
      validate(a); // a malformed or unreviewed request is refused before the helper, Git or any directory is touched
      // SW-068 acceptance gate: a real-CLI operation is not enabled unless execution telemetry is initialized and writable (fail closed).
      try { telemetry.assertWritable(); } catch { throw new ProvisionError('TELEMETRY_UNAVAILABLE'); }
      await ensureRuntime();
      const pinned = await pin(a);
      try {
        ledger.insertProvisionedOperation({
          pluginId: a.pluginId, operationId: a.operationId, profileId: a.profileId, executablePath: registry.get(a.pluginId)!.executable.canonicalPath,
          executableSha256: pinned.sha, codeInputs: registry.get(a.pluginId)!.codeInputs.map((c) => c.canonicalPath), codeInputsSha256: pinned.codeSha, manifestFingerprint: pinned.fingerprint, createdAt: iso(),
        }, iso());
      } catch { throw new ProvisionError('PERSIST_FAILED'); }
      selections.push({ pluginId: a.pluginId, operationId: a.operationId });
      attachExecutor(a.pluginId, active[a.profileId]);
      await rebuildCatalog();
      return { executableSha256: pinned.sha, manifestFingerprint: pinned.fingerprint };
    },
    listProvisioned: () => ledger.listProvisionedOperations().map((r) => ({ pluginId: r.pluginId, operationId: r.operationId, profileId: r.profileId, enabled: r.enabled, executableSha256: r.executableSha256, disabledReason: r.disabledReason })),
    disableProvisioned(pluginId, operationId) {
      const ok = ledger.disableProvisionedOperation(pluginId, operationId, 'DISABLED_BY_OPERATOR', iso());
      if (!ok) return false;
      disabledNow.add(keyOf(pluginId, operationId));
      const i = selections.findIndex((s) => s.pluginId === pluginId && s.operationId === operationId);
      if (i >= 0) selections.splice(i, 1);
      const ex = executors.get(pluginId);
      if (ex) { retired.set(pluginId, ex); executors.delete(pluginId); }
      void rebuildCatalog();
      return true;
    },
    launcher: {
      launch(principalId, runId) {
        const run = ledger.getRunDetailForPrincipal(principalId, runId);
        const ex = run ? executors.get(run.pluginId) : undefined;
        if (!ex) return; // nothing provisioned for this plugin: the run stays QUEUED and nothing starts
        const p = ex.execute(principalId, runId).catch(() => undefined);
        inflight.add(p);
        void p.finally(() => inflight.delete(p));
      },
      async cancel(principalId, runId) {
        const run = ledger.getRunDetailForPrincipal(principalId, runId);
        if (!run) return 'NOT_FOUND';
        const ex = executors.get(run.pluginId) ?? retired.get(run.pluginId);
        if (!ex) return 'NOT_EXECUTING';
        const r = await ex.cancel(principalId, runId);
        return r.kind === 'CANCEL_REQUESTED' ? 'REQUESTED' : r.kind === 'NOT_FOUND' ? 'NOT_FOUND' : 'NOT_EXECUTING';
      },
    },
  };
}

/** One constructor site for existing restricted and explicitly qualified caller execution. */
function constructRunExecutor(...args:ConstructorParameters<typeof RunExecutor>):RunExecutor{return new RunExecutor(...args);}

/** C06 composition only. No default/fallback caller execution; C05 must supply its qualified policy callbacks. */
export function createInstalledCliExecutorFactory(o:{projectRoot:string;dataRoot:string;ledger:SqliteLedger;telemetry:ExecutionTelemetry;now?:()=>number}):InstalledCliExecutorFactory {
  let selected:Promise<WindowsJobSupervisor>|undefined;
  const supervisor=()=>selected??=(async()=>{
    const m=await import(pathToFileURL(join(o.projectRoot,'apps/daemon/src/runtime/windows/buildSupervisor.mjs')).href) as {verifyBuild:()=>{helperPath:string;helperSha256:string};buildSupervisor:()=>unknown};
    let b;try{b=m.verifyBuild();}catch{m.buildSupervisor();b=m.verifyBuild();}
    return createWindowsJobSupervisor({helperPath:b.helperPath,helperSha256:b.helperSha256,executionIdentity:'CALLER_TOKEN'});
  })();
  return async input=>{
    const temp=join(o.dataRoot,'cli-scratch',createHash('sha256').update(JSON.stringify([input.principalId,input.projectRoot,input.manifest.id])).digest('hex').slice(0,24));mkdirSync(temp,{recursive:true});
    const driver=createGenericFiniteCommandDriver({...input,childTempDirectory:temp,supervisor:await supervisor(),assertEvidenceWritable:()=>o.telemetry.assertWritable(),argvSuffix:{'op.mdk.index-status':['--language','typescript'],'op.mdk.index-refresh':['--language','typescript']}});
    return constructRunExecutor(o.ledger,input.authority,driver,createGitObserver({gitExecutablePath:findGit()}),o.now,{telemetry:o.telemetry,requireTelemetry:true,executionProfile:'TRUSTED_INSTALLED_CLI_CALLER'});
  };
}

/** Read-only launcher capability check: never compiles or starts the helper. */
export async function checkInstalledCliLauncher(projectRoot:string):Promise<boolean>{
  if(process.platform!=='win32')return false;
  try{const m=await import(pathToFileURL(join(projectRoot,'apps/daemon/src/runtime/windows/buildSupervisor.mjs')).href) as {verifyBuild:()=>unknown};m.verifyBuild();return true;}catch{return false;}
}
