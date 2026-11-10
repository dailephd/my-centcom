import {
  AuthorizedInvocationSchema,
  CancelReceiptSchema,
  CapabilityReportSchema,
  NormalizedEventV1Schema,
  NormalizedResultSchema,
  RunReceiptSchema,
  type AuthorizedInvocation,
  type CancelReceipt,
  type CapabilityReport,
  type NormalizedEvent,
  type NormalizedResult,
  type PluginDriver,
  type RunId,
  type RunReceipt,
} from '@my-centcom/contracts';
import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { createBoundedProcessHost, DEFAULT_PROCESS_HOST_LIMITS, MAX_PROCESS_HOST_TIMEOUT_MS, ProcessHostError, type ProcessHostResult, type ProcessObserver } from '../../runtime/boundedProcessHost.js';
import type { ExecutionIdentity, StdinStatus, WindowsJobSupervisor } from '../../runtime/windows/windowsJobSupervisor.js';
import type { VerifiedCapabilityRegistry } from '../registry/verifiedCapabilityRegistry.js';

/**
 * C06 generic finite-CLI driver (SW-051): the single selected driver, conforming to PluginDriver (probe, invoke, observe, cancel,
 * collect). It runs ONE operation of ONE pinned plugin through the shared bounded process host and the Windows Job supervisor.
 *
 * Fixed security posture (not configurable by any invocation):
 *  - There is no plain-spawn path. The trusted constructor must pass a supervisor whose fixed identity is RESTRICTED_LOW_INTEGRITY;
 *    anything else is refused at construction, so a failed or absent restricted identity can never fall back to the caller token.
 *  - The executable, its SHA-256 and the argument vector come ONLY from the C04 pinned record, re-inspected at invoke time and
 *    required to equal the fingerprint and digest the coordinator durably recorded at prepare time. The host re-hashes the file
 *    immediately before creation. A template containing a known permission-bypass flag is refused.
 *  - The prompt is substituted into exactly one whole template element equal to PROMPT_PLACEHOLDER. A prompt the host cannot carry
 *    as one argument (control characters such as newlines, oversize) or that could be parsed as an option is refused before any
 *    process exists (PROMPT_UNREPRESENTABLE). This is a recorded limitation, not a silent rewrite.
 *  - SW-052 stdin transport: an operation whose PINNED manifest declares inputTransport {kind:'stdin_utf8'} (and only when this driver was
 *    constructed with enableStdinTransport=true) receives the approved prompt as UTF-8 bytes on a private pipe, written once and closed. Its
 *    argv template must NOT contain the prompt placeholder, so the prompt can never also reach argv. The prompt's SHA-256 must equal the digest
 *    the coordinator took from the immutable acceptance-time snapshot. Operations without the field are exactly the SW-051 argv operations.
 *  - SW-052 script identity: an interpreter (node, python, powershell, cmd, ...) executes code the interpreter's own digest does not describe.
 *    Such an operation is DISABLED (SCRIPT_UNPINNED) unless trusted composition pinned every code-bearing file, and every pinned file must be
 *    an exact element of the argv template. Pinning is by content digest, size and file id (revalidated at prepare and at invoke); the OS
 *    does not give an atomic launch identity, so a residual race between the check and the interpreter opening the file stays NOT_VERIFIED.
 *  - SW-052 timeout: the pinned operation's timeoutMs is honoured up to MAX_PROCESS_HOST_TIMEOUT_MS (120 s); above that the operation is
 *    refused (TIMEOUT_EXCEEDS_LIMIT), never silently clamped. A request cannot supply a timeout.
 *  - securityTier must be PATH_CHECKS_ONLY. This driver never claims OS enforcement or filesystem confinement.
 *
 * Output: stdout is buffered by the host and parsed after exit (supportsStreaming=false). The provider-specific parser lives here
 * only: 'codex-exec-jsonl-v1' maps the frame shapes recorded by SW-024/SW-025 (thread.started, turn.started, item.started /
 * item.completed with agent_message or command_execution, turn.completed). Any other line is kept as a bounded stdout_chunk.
 * Agent prose is untrusted data; a final message is reported, never treated as validation.
 */

export const PROMPT_PLACEHOLDER = '{{prompt}}';
export type OutputProfile = 'codex-exec-jsonl-v1';

export type DriverErrorCode =
  | 'DRIVER_CONFIG_INVALID'
  | 'INVOCATION_INVALID'
  | 'PLUGIN_MISMATCH'
  | 'SECURITY_TIER_UNSUPPORTED'
  | 'NOT_PREPARED'
  | 'DUPLICATE_RUN'
  | 'UNKNOWN_RUN'
  | 'EXECUTABLE_CHANGED'
  | 'OPERATION_UNKNOWN'
  | 'TEMPLATE_UNSAFE'
  | 'PROMPT_UNREPRESENTABLE'
  | 'INPUT_INVALID'
  | 'PROMPT_DIGEST_MISMATCH';

export class DriverError extends Error {
  constructor(public readonly code: DriverErrorCode) {
    super(code);
    this.name = 'DriverError';
  }
}

export type PrepareResult =
  | { readonly ok: true; readonly plan: LaunchPlan }
  | { readonly ok: false; readonly code: 'TRUSTED_CLI_CONFIG_UNREVIEWED' | 'TRUSTED_CLI_CONSENT_REQUIRED' | 'MODEL_BOUNDARY_UNVERIFIED' | 'EXECUTABLE_CHANGED' | 'OPERATION_UNKNOWN' | 'TEMPLATE_UNSAFE' | 'PLUGIN_MISMATCH' | 'DUPLICATE_RUN' | 'TRANSPORT_NOT_ENABLED' | 'TIMEOUT_EXCEEDS_LIMIT' | 'SCRIPT_UNPINNED' | 'CODE_INPUT_NOT_IN_TEMPLATE' };

export type LaunchPlan = Readonly<{
  runId: string;
  pluginId: string;
  operationId: string;
  manifestFingerprint: string;
  executableSha256: string;
  effectClass: string;
  timeoutMs: number;
  maxOutputBytes: number;
  executionIdentity: ExecutionIdentity;
  /** SW-052: how the prompt reaches the CLI for this operation (from the pinned manifest). */
  inputTransport: 'ARGV' | 'STDIN' | 'NONE';
  stdinMaxBytes: number | null;
  /** SW-068: the pinned argv TEMPLATE (never a prompt: stdin/fixed operations contain no placeholder), recorded as launch configuration evidence. */
  argvTemplate: readonly string[];
  /** SW-052: digest over the pinned code-bearing inputs, or null when none are pinned. */
  codeInputsSha256: string | null;
}>;

export type DriverRunOutcome =
  | Readonly<{ kind: 'NOT_LAUNCHED'; code: string }>
  | Readonly<{
      kind: 'FINISHED';
      processOutcome: ProcessHostResult['outcome'];
      processLaunched: boolean;
      exitCode: number | null;
      treeTerminated: boolean | null;
      executionIdentity: ExecutionIdentity | null;
      childTokenVerified: boolean;
      jobAssignedBeforeResume: boolean;
      supervisionProtocol: string | null;
      stdoutSha256: string;
      stdoutBytes: number;
      stdoutTruncated: boolean;
      stderrBytes: number;
      stderrTruncated: boolean;
      stdinStatus: StdinStatus;
      stdinBytesWritten: number | null;
      stdinBytesExpected: number | null;
      durationMs: number;
      finalMessage: string | null;
      unparsedLines: number;
      events: readonly NormalizedEvent[];
    }>;

export interface FiniteCliDriver extends PluginDriver {
  readonly pluginId: string;
  readonly executionIdentity: ExecutionIdentity;
  /** No process. Re-inspects the pinned operation and returns the identity the coordinator must durably record before invoke. */
  prepare(runId: string, operationId: string): Promise<PrepareResult>;
  /** Settles once the run is over (or was never launched). */
  outcome(runId: string): Promise<DriverRunOutcome>;
  /** SW-068: the provider output profile (selects provider diagnostic rules and the parser). */
  readonly outputProfile: OutputProfile;
  /** SW-068: attaches the incremental evidence sink for a PREPARED run; honoured by the next invoke of that run. */
  attachObserver(runId: string, observer: ProcessObserver): void;
}

const INTERPRETERS = new Set(['node', 'nodejs', 'python', 'python3', 'pythonw', 'py', 'powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'bash', 'sh', 'deno', 'bun', 'ruby', 'perl', 'java', 'javaw', 'php', 'lua']);
const FORBIDDEN_TEMPLATE = /dangerous|yolo|full-auto|danger-full-access|bypass|skip-permissions|--add-dir|allow-all/i;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const MAX_EVENTS = 1000;
const MAX_TEXT = 8192;
const MAX_SUMMARY = 8192;

const bounded = (s: string, max = MAX_TEXT): { text: string; truncated: boolean } =>
  s.length > max ? { text: s.slice(0, max), truncated: true } : { text: s, truncated: false };
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : undefined);

interface RunEntry {
  plan: LaunchPlan;
  invoked: boolean;
  cancelRequested: boolean;
  projectId?: string;
  settled?: Promise<DriverRunOutcome>;
  cancel?: () => Promise<boolean>;
  observer?: ProcessObserver;
}

export function createFiniteCliDriver(config: {
  pluginId: string;
  registry: VerifiedCapabilityRegistry;
  supervisor: WindowsJobSupervisor;
  /** TRUSTED canonical directory for the child's TEMP/TMP (must be usable by the restricted identity). */
  childTempDirectory: string;
  /** TRUSTED extra environment (see the host's trustedEnvironment). */
  trustedEnvironment?: { containmentRoot: string; entries: Readonly<Record<string, string>>; files?: Readonly<Record<string, { path: string; sha256: string }>> };
  outputProfile: OutputProfile;
  /** TRUSTED (SW-052): allow operations that declare the stdin_utf8 input transport. Default false = such operations are refused at prepare. */
  enableStdinTransport?: boolean;
  /**
   * TRUSTED (SW-053): operation ids that are FIXED, prompt-less commands (e.g. --version / --help). Their pinned argv template must contain no
   * prompt placeholder; the approved prompt is still snapshotted by the coordinator but is delivered nowhere (transport 'NONE'). Default: none,
   * so a template without a placeholder stays TEMPLATE_UNSAFE (an agent operation can never silently drop its prompt).
   */
  fixedNoPromptOperations?: readonly string[];
  /**
   * TRUSTED (SW-074): per-run trusted environment additions (a run-scoped capability file pinned by digest, and an audit directory), computed from the AUTHORIZED invocation only.
   * Returning undefined means "no capability could be issued": the run is NOT launched (fail closed). release() is called exactly once after the run settles or fails to launch.
   * The values pass through the host's trustedEnvironment validation (containment, pinned-file digest) like every other trusted value; the driver adds no new environment path.
   */
  runEnvironment?: {
    resolve(inv: AuthorizedInvocation): { entries?: Readonly<Record<string, string>>; files?: Readonly<Record<string, { path: string; sha256: string }>>; /** SW-077: the agent process runs in THIS directory (a run-scoped project view) instead of the approved project root. */ workingDirectory?: string } | undefined;
    release(runId: string): void;
  };
  now?: () => number;
}): FiniteCliDriver {
  if (config === null || typeof config !== 'object') throw new DriverError('DRIVER_CONFIG_INVALID');
  const { pluginId, registry, supervisor, childTempDirectory, trustedEnvironment, outputProfile } = config;
  const stdinEnabled = config.enableStdinTransport === true;
  const fixedNoPrompt: ReadonlySet<string> = new Set(Array.isArray(config.fixedNoPromptOperations) ? config.fixedNoPromptOperations.filter((s): s is string => typeof s === 'string' && s.length > 0) : []);
  const now = config.now ?? Date.now;
  if (typeof pluginId !== 'string' || pluginId.length === 0) throw new DriverError('DRIVER_CONFIG_INVALID');
  if (!registry || typeof registry.inspectOperation !== 'function') throw new DriverError('DRIVER_CONFIG_INVALID');
  // No fallback: only the verified restricted identity is acceptable for this driver.
  if (!supervisor || supervisor.kind !== 'WINDOWS_JOB_SUPERVISOR' || supervisor.executionIdentity !== 'RESTRICTED_LOW_INTEGRITY') {
    throw new DriverError('DRIVER_CONFIG_INVALID');
  }
  if (typeof childTempDirectory !== 'string' || childTempDirectory.length === 0) throw new DriverError('DRIVER_CONFIG_INVALID');
  if (outputProfile !== 'codex-exec-jsonl-v1') throw new DriverError('DRIVER_CONFIG_INVALID');
  const systemRoot = process.env.SystemRoot;
  if (typeof systemRoot !== 'string') throw new DriverError('DRIVER_CONFIG_INVALID');

  const runs = new Map<string, RunEntry>();

  function templateIsSafe(template: readonly string[], mode: 'ARGV' | 'STDIN' | 'NONE'): boolean {
    // argv transport: the prompt is exactly one whole element. stdin transport / fixed prompt-less command: the prompt can NEVER be in argv, so no placeholder at all.
    if (template.filter((a) => a === PROMPT_PLACEHOLDER).length !== (mode === 'ARGV' ? 1 : 0)) return false;
    return !template.some((a) => FORBIDDEN_TEMPLATE.test(a) || (a !== PROMPT_PLACEHOLDER && a.includes('{{')));
  }

  async function prepare(runId: string, operationId: string): Promise<PrepareResult> {
    if (typeof runId !== 'string' || runId.length === 0 || typeof operationId !== 'string') return { ok: false, code: 'OPERATION_UNKNOWN' };
    // A plan may be refreshed until the run is invoked (e.g. a launch refused for a busy worktree); never after.
    if (runs.get(runId)?.invoked) return { ok: false, code: 'DUPLICATE_RUN' };
    const ins = await registry.inspectOperation(pluginId, operationId);
    if (!ins.ok) return { ok: false, code: ins.reason === 'UNKNOWN_OPERATION' || ins.reason === 'UNKNOWN_PLUGIN' ? 'OPERATION_UNKNOWN' : 'EXECUTABLE_CHANGED' };
    const transport = ins.operation.inputTransport;
    if (transport !== null && !stdinEnabled) return { ok: false, code: 'TRANSPORT_NOT_ENABLED' };
    const mode: 'ARGV' | 'STDIN' | 'NONE' = transport !== null ? 'STDIN' : fixedNoPrompt.has(operationId) ? 'NONE' : 'ARGV';
    if (!templateIsSafe(ins.operation.argvTemplate, mode)) return { ok: false, code: 'TEMPLATE_UNSAFE' };
    if (ins.operation.timeoutMs > MAX_PROCESS_HOST_TIMEOUT_MS) return { ok: false, code: 'TIMEOUT_EXCEEDS_LIMIT' };
    const interp = basename(ins.record.executable.canonicalPath).toLowerCase().replace(/\.exe$/, '');
    if (INTERPRETERS.has(interp) && ins.record.codeInputs.length === 0) return { ok: false, code: 'SCRIPT_UNPINNED' };
    const lowerTemplate = ins.operation.argvTemplate.map((a) => a.toLowerCase());
    for (const ci of ins.record.codeInputs) if (!lowerTemplate.includes(ci.canonicalPath.toLowerCase())) return { ok: false, code: 'CODE_INPUT_NOT_IN_TEMPLATE' };
    const plan: LaunchPlan = Object.freeze({
      runId,
      pluginId,
      operationId,
      manifestFingerprint: ins.record.manifestFingerprint,
      executableSha256: ins.record.executable.sha256,
      effectClass: ins.operation.effectClass,
      timeoutMs: ins.operation.timeoutMs,
      maxOutputBytes: Math.min(ins.operation.maxOutputBytes, DEFAULT_PROCESS_HOST_LIMITS.maxStdoutBytes),
      executionIdentity: supervisor.executionIdentity,
      inputTransport: mode,
      argvTemplate: Object.freeze([...ins.operation.argvTemplate]),
      stdinMaxBytes: transport === null ? null : transport.maxBytes,
      codeInputsSha256: ins.record.codeInputsSha256,
    });
    if (runs.get(runId)?.invoked) return { ok: false, code: 'DUPLICATE_RUN' }; // re-checked after the await
    runs.set(runId, { plan, invoked: false, cancelRequested: false });
    return { ok: true, plan };
  }

  function buildArgs(template: readonly string[], prompt: string, maxArgvBytes: number): string[] {
    if (prompt.length === 0 || CONTROL.test(prompt)) throw new DriverError('PROMPT_UNREPRESENTABLE');
    const at = template.indexOf(PROMPT_PLACEHOLDER);
    if (prompt.startsWith('-') && template[at - 1] !== '--') throw new DriverError('PROMPT_UNREPRESENTABLE'); // could be read as an option
    const args = template.map((a) => (a === PROMPT_PLACEHOLDER ? prompt : a));
    const bytes = args.reduce((n, a) => n + Buffer.byteLength(a, 'utf8') + 1, 0);
    if (bytes > maxArgvBytes) throw new DriverError('PROMPT_UNREPRESENTABLE');
    return args;
  }

  function invoke(request: AuthorizedInvocation): Promise<RunReceipt> {
    return (async () => {
      const parsed = AuthorizedInvocationSchema.safeParse(request);
      if (!parsed.success) throw new DriverError('INVOCATION_INVALID');
      const inv = parsed.data;
      if (inv.pluginId !== pluginId) throw new DriverError('PLUGIN_MISMATCH');
      if (inv.securityTier !== 'PATH_CHECKS_ONLY') throw new DriverError('SECURITY_TIER_UNSUPPORTED');
      const entry = runs.get(inv.runId);
      if (!entry) throw new DriverError('NOT_PREPARED');
      if (entry.invoked) throw new DriverError('DUPLICATE_RUN');
      if (entry.plan.operationId !== inv.operationId) throw new DriverError('INVOCATION_INVALID');
      entry.invoked = true; // spent before any await: a run id is invoked at most once
      entry.projectId = inv.projectId;
      const settle = (o: DriverRunOutcome): Promise<DriverRunOutcome> => {
        if (o.kind === 'NOT_LAUNCHED') { try { entry.observer?.lifecycle('FAILED_NOT_LAUNCHED', { code: o.code }); } catch { /* evidence is best-effort */ } }
        return Promise.resolve(Object.freeze(o));
      };
      if (entry.cancelRequested) {
        entry.settled = settle({ kind: 'NOT_LAUNCHED', code: 'CANCELLED_BEFORE_LAUNCH' });
        return receipt(inv);
      }
      // Re-inspect: the pinned identity must still be exactly what was durably recorded at prepare time.
      const ins = await registry.inspectOperation(pluginId, inv.operationId);
      if (!ins.ok || ins.record.manifestFingerprint !== entry.plan.manifestFingerprint || ins.record.executable.sha256 !== entry.plan.executableSha256 || ins.record.codeInputsSha256 !== entry.plan.codeInputsSha256) {
        entry.settled = settle({ kind: 'NOT_LAUNCHED', code: 'EXECUTABLE_CHANGED' });
        return receipt(inv);
      }
      let runTrusted = trustedEnvironment;
      let runEnvRelease: (() => void) | undefined;
      let runCwd = inv.workingDirectory;
      if (config.runEnvironment) {
        const extra = (() => { try { return config.runEnvironment.resolve(inv); } catch { return undefined; } })();
        if (!extra || !trustedEnvironment) {
          entry.settled = settle({ kind: 'NOT_LAUNCHED', code: 'PROJECT_READ_UNAVAILABLE' });
          return receipt(inv);
        }
        if (typeof extra.workingDirectory === 'string' && extra.workingDirectory.length > 0) runCwd = extra.workingDirectory;
        const release = config.runEnvironment.release;
        runEnvRelease = () => { try { release(inv.runId); } catch { /* best-effort: the capability also expires */ } };
        runTrusted = {
          containmentRoot: trustedEnvironment.containmentRoot,
          entries: { ...trustedEnvironment.entries, ...(extra.entries ?? {}) },
          files: { ...(trustedEnvironment.files ?? {}), ...(extra.files ?? {}) },
        };
      }
      const prompt = inv.params.prompt;
      const stdinMode = entry.plan.inputTransport === 'STDIN';
      let args: string[];
      try {
        if (typeof prompt !== 'string') throw new DriverError(stdinMode ? 'INPUT_INVALID' : 'PROMPT_UNREPRESENTABLE');
        // The prompt must be exactly the one the coordinator took from the immutable acceptance-time snapshot.
        const digest = inv.params.promptSha256;
        if (stdinMode || digest !== undefined) {
          if (typeof digest !== 'string' || digest !== createHash('sha256').update(prompt, 'utf8').digest('hex')) throw new DriverError('PROMPT_DIGEST_MISMATCH');
        }
        if (entry.plan.inputTransport === 'NONE') {
          args = [...ins.operation.argvTemplate]; // fixed command: nothing derived from the prompt reaches argv, stdin or the environment
        } else if (stdinMode) {
          if (prompt.length === 0 || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(prompt) || prompt.includes('\u0000')) throw new DriverError('INPUT_INVALID');
          if (Buffer.byteLength(prompt, 'utf8') > (entry.plan.stdinMaxBytes as number)) throw new DriverError('INPUT_INVALID');
          args = [...ins.operation.argvTemplate]; // fixed template: the prompt is never part of argv
        } else {
          args = buildArgs(ins.operation.argvTemplate, prompt, DEFAULT_PROCESS_HOST_LIMITS.maxArgvBytes);
        }
      } catch (e) {
        runEnvRelease?.(); entry.settled = settle({ kind: 'NOT_LAUNCHED', code: e instanceof DriverError ? e.code : 'PROMPT_UNREPRESENTABLE' });
        return receipt(inv);
      }
      let host: ReturnType<typeof createBoundedProcessHost>;
      try {
        host = createBoundedProcessHost({
          approvedProjectRoot: runCwd,
          approvedExecutablePath: ins.record.executable.canonicalPath,
          approvedExecutableSha256: entry.plan.executableSha256,
          supervisor,
          limits: {
            timeoutMs: Math.min(inv.timeoutMs, entry.plan.timeoutMs),
            maxStdoutBytes: entry.plan.maxOutputBytes,
            maxStderrBytes: entry.plan.maxOutputBytes,
          },
          ...(runTrusted ? { trustedEnvironment: runTrusted } : {}),
          ...(stdinMode ? { stdin: { maxBytes: entry.plan.stdinMaxBytes as number } } : {}),
          ...(entry.observer ? { observer: entry.observer } : {}),
        });
      } catch (e) {
        runEnvRelease?.(); entry.settled = settle({ kind: 'NOT_LAUNCHED', code: e instanceof ProcessHostError ? e.code : 'HOST_UNAVAILABLE' });
        return receipt(inv);
      }
      if (entry.cancelRequested) { // a cancel that arrived during the awaits above; nothing between here and run() yields
        runEnvRelease?.(); entry.settled = settle({ kind: 'NOT_LAUNCHED', code: 'CANCELLED_BEFORE_LAUNCH' });
        return receipt(inv);
      }
      const running = host.run({
        runId: inv.runId,
        executablePath: ins.record.executable.canonicalPath,
        args,
        cwd: runCwd,
        environment: { SystemRoot: systemRoot as string, TEMP: childTempDirectory, TMP: childTempDirectory },
        ...(stdinMode ? { stdinUtf8: prompt as string } : {}),
      });
      entry.cancel = () => host.cancel(inv.runId);
      entry.settled = running.then(
        (r) => Object.freeze(toOutcome(inv, r)),
        (e) => { const code = e instanceof ProcessHostError ? e.code : 'HOST_FAILED'; try { entry.observer?.lifecycle('FAILED_NOT_LAUNCHED', { code }); } catch { /* best-effort */ } return Object.freeze({ kind: 'NOT_LAUNCHED' as const, code }); }
      ).finally(() => { void host.close(); runEnvRelease?.(); });
      return receipt(inv);
    })();
  }

  function receipt(inv: AuthorizedInvocation): RunReceipt {
    return RunReceiptSchema.parse({ runId: inv.runId, pluginId: inv.pluginId, operationId: inv.operationId, startedAt: new Date(now()).toISOString() });
  }

  function toOutcome(inv: AuthorizedInvocation, r: ProcessHostResult): DriverRunOutcome {
    const sev = r.supervision;
    const parsed = parseCodexExecJsonl(inv, r, now);
    return {
      kind: 'FINISHED',
      processOutcome: r.outcome,
      processLaunched: sev ? sev.processLaunched : false,
      exitCode: r.exitCode,
      treeTerminated: r.processTreeTerminated,
      executionIdentity: sev ? sev.executionIdentity : null,
      childTokenVerified: sev ? sev.childTokenVerified : false,
      jobAssignedBeforeResume: sev ? sev.jobAssignedBeforeResume : false,
      supervisionProtocol: sev ? sev.protocol : null,
      stdoutSha256: createHash('sha256').update(r.stdoutUtf8, 'utf8').digest('hex'),
      stdoutBytes: Buffer.byteLength(r.stdoutUtf8, 'utf8'),
      stdoutTruncated: r.stdoutTruncated,
      stderrBytes: Buffer.byteLength(r.stderrUtf8, 'utf8'),
      stderrTruncated: r.stderrTruncated,
      stdinStatus: sev ? sev.stdinStatus : 'NOT_REQUESTED',
      stdinBytesWritten: sev ? sev.stdinBytesWritten : null,
      stdinBytesExpected: sev ? sev.stdinBytesExpected : null,
      durationMs: r.durationMs,
      finalMessage: parsed.finalMessage,
      unparsedLines: parsed.unparsedLines,
      events: Object.freeze(parsed.events),
    };
  }

  async function outcome(runId: string): Promise<DriverRunOutcome> {
    const entry = runs.get(runId);
    if (!entry || !entry.settled) throw new DriverError('UNKNOWN_RUN');
    return entry.settled;
  }

  async function* observe(runId: RunId): AsyncIterable<NormalizedEvent> {
    const o = await outcome(runId);
    if (o.kind === 'FINISHED') for (const e of o.events) yield e;
  }

  async function cancel(runId: RunId, reason: string): Promise<CancelReceipt> {
    const entry = runs.get(runId);
    const at = (): string => new Date(now()).toISOString();
    if (!entry) return CancelReceiptSchema.parse({ runId, cancelledAt: at(), acknowledged: false, processTerminated: false, reason });
    entry.cancelRequested = true;
    if (!entry.settled) return CancelReceiptSchema.parse({ runId, cancelledAt: at(), acknowledged: true, processTerminated: false, reason }); // never launched
    if (entry.cancel) await entry.cancel();
    const o = await entry.settled;
    const terminated = o.kind === 'FINISHED' && o.processOutcome === 'CANCELLED' && (o.treeTerminated === true || !o.processLaunched);
    return CancelReceiptSchema.parse({ runId, cancelledAt: at(), acknowledged: true, processTerminated: terminated, reason });
  }

  async function collect(runId: RunId): Promise<NormalizedResult> {
    const o = await outcome(runId);
    if (o.kind !== 'FINISHED' || !o.processLaunched) throw new DriverError('UNKNOWN_RUN'); // never manufacture a result for a run that did not execute
    return NormalizedResultSchema.parse({
      runId,
      exitCode: o.exitCode ?? -1,
      durationMs: Math.max(0, Math.round(o.durationMs)),
      outputSummary: bounded(o.finalMessage ?? '', MAX_SUMMARY).text,
      completedAt: new Date(now()).toISOString(),
    });
  }

  async function probe(): Promise<CapabilityReport> {
    const rec = registry.get(pluginId);
    const live = rec ? await registry.revalidate(pluginId) : undefined;
    return CapabilityReportSchema.parse({
      pluginId,
      installed: live?.ok === true,
      ...(rec ? { installedVersion: rec.version } : {}),
      capabilities: { supportsSession: false, supportsApproval: false, supportsResume: false, supportsStreaming: false },
      details: {
        driverType: 'FINITE_CLI',
        outputProfile,
        versionSource: 'MANIFEST_DECLARED',
        behavioralProbe: 'NOT_PERFORMED',
        executionIdentity: supervisor.executionIdentity,
        securityTier: 'PATH_CHECKS_ONLY',
      },
    });
  }

  return Object.freeze({
    pluginId,
    executionIdentity: supervisor.executionIdentity,
    outputProfile,
    attachObserver(runId: string, observer: ProcessObserver): void {
      const e = runs.get(runId);
      if (e && !e.invoked) e.observer = observer; // only before the run is invoked: evidence is attached to exactly one launch
    },
    prepare,
    outcome,
    probe,
    invoke,
    observe,
    cancel,
    collect,
  });
}

/**
 * SW-066: the assistant text of one completed item, EXACTLY as the CLI wrote it (no trimming, joining separators or normalization). Two shapes were observed from
 * real Codex runs across versions and both are accepted, so a CLI update that switches shape does not silently turn every run into NO_FINAL_TEXT:
 *   {type:'agent_message', text}                                   (SW-024/025)
 *   {type:'message', role:'assistant', content:[{type:'text'|'output_text', text}, ...]}   (SW-003; the parts are concatenated in order, nothing between them)
 * Anything else (a user message, a reasoning item, a part of another kind) yields undefined and is kept only as a bounded event, never as the final message.
 */
function assistantText(item: Record<string, unknown> | undefined): string | undefined {
  if (!item) return undefined;
  if (item.type === 'agent_message') return typeof item.text === 'string' ? item.text : undefined;
  if (item.type === 'message' && item.role === 'assistant' && Array.isArray(item.content) && item.content.length > 0) {
    let out = '';
    for (const part of item.content) {
      if (!isObj(part) || (part.type !== 'text' && part.type !== 'output_text') || typeof part.text !== 'string') return undefined; // a part this parser does not understand: not guessed
      out += part.text;
    }
    return out;
  }
  return undefined;
}

/**
 * SW-067: a failed Codex run (exit 1 after its reconnect loop) used to leave only frame TYPE names behind, so the cause could not be diagnosed afterwards. For the
 * frames that report a problem, a short plain-text message is kept (control characters removed, 300 characters). Bearer-style secrets and long opaque tokens are
 * masked. This is the CLI's own diagnostic prose; it is never treated as a result and never reaches the final message.
 */
const DIAGNOSTIC_FRAMES = new Set(['error', 'turn.failed', 'thread.error', 'stream_error']);
function maskDiag(raw: string, max: number): string {
  const cleaned = Array.from(raw).map((ch) => (ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127 ? ' ' : ch)).join('');
  return cleaned.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [MASKED]').replace(/[A-Za-z0-9_-]{40,}/g, '[MASKED]').replace(/\s+/g, ' ').trim().slice(0, max);
}
function frameDiagnostic(frame: Record<string, unknown>, item: Record<string, unknown> | undefined): string | undefined {
  const err = isObj(frame.error) ? frame.error : undefined;
  const msg = typeof frame.message === 'string' ? frame.message : typeof err?.message === 'string' ? err.message
    : item && item.type === 'error' && typeof item.message === 'string' ? item.message : undefined;
  return msg === undefined ? undefined : maskDiag(msg, 300);
}

/** Provider-specific parser (codex-exec-jsonl-v1). Bounded; every unrecognized line is kept as data, never executed or trusted. Exported for the pure fidelity tests. */
export function parseCodexExecJsonl(inv: AuthorizedInvocation, r: ProcessHostResult, now: () => number): { events: NormalizedEvent[]; finalMessage: string | null; unparsedLines: number } {
  const events: NormalizedEvent[] = [];
  let session: string | undefined;
  let finalMessage: string | null = null;
  let unparsedLines = 0;
  let dropped = 0;
  const ts = new Date(now()).toISOString();
  const push = (eventKind: NormalizedEvent['eventKind'], payload: Record<string, unknown>): void => {
    if (events.length >= MAX_EVENTS - 1) { dropped += 1; return; } // keep room for the terminal event
    events.push(NormalizedEventV1Schema.parse({
      schemaVersion: 1, eventId: `evt.${inv.runId}.${events.length + 1}`, runId: inv.runId, projectId: inv.projectId, pluginId: inv.pluginId,
      timestamp: ts, eventKind, payload: { sequence: events.length + 1, ...payload }, ...(session ? { nativeSessionId: session } : {}),
    }));
  };
  push('run_started', { operationId: inv.operationId, observation: 'RECONSTRUCTED_AFTER_EXIT' });
  for (const raw of r.stdoutUtf8.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line.trim().length === 0) continue;
    let frame: unknown;
    try { frame = JSON.parse(line); } catch { frame = undefined; }
    if (!isObj(frame) || typeof frame.type !== 'string') {
      unparsedLines += 1;
      const b = bounded(line);
      push('stdout_chunk', { text: b.text, truncated: b.truncated });
      continue;
    }
    const item = isObj(frame.item) ? frame.item : undefined;
    switch (frame.type) {
      case 'thread.started':
        if (typeof frame.thread_id === 'string' && frame.thread_id.length > 0 && frame.thread_id.length <= 128 && !CONTROL.test(frame.thread_id)) session = frame.thread_id;
        break;
      case 'turn.started':
        push('agent_turn_started', {});
        break;
      case 'turn.completed': {
        const u = isObj(frame.usage) ? frame.usage : {};
        push('agent_turn_completed', { usage: { inputTokens: num(u.input_tokens), cachedInputTokens: num(u.cached_input_tokens), outputTokens: num(u.output_tokens) } });
        break;
      }
      case 'item.started':
      case 'item.completed':
        if (frame.type === 'item.completed' && assistantText(item) !== undefined) {
          const b = bounded(assistantText(item) as string);
          finalMessage = b.text;
          push('agent_message', { text: b.text, truncated: b.truncated });
        } else if (item?.type === 'command_execution') {
          const cmd = bounded(typeof item.command === 'string' ? item.command : '', 2048);
          push('tool_call', {
            phase: frame.type === 'item.started' ? 'started' : 'completed',
            command: cmd.text, commandTruncated: cmd.truncated,
            status: typeof item.status === 'string' ? item.status.slice(0, 32) : null,
            exitCode: typeof item.exit_code === 'number' && Number.isSafeInteger(item.exit_code) ? item.exit_code : null,
          });
        } else {
          const dg = frameDiagnostic(frame, item);
          push('stdout_chunk', { frameType: frame.type, itemType: typeof item?.type === 'string' ? item.type.slice(0, 64) : null, ...(dg !== undefined ? { detail: dg } : {}) });
        }
        break;
      default:
        const dg = DIAGNOSTIC_FRAMES.has(frame.type) ? frameDiagnostic(frame, undefined) : undefined;
        push('stdout_chunk', { frameType: frame.type.slice(0, 64), ...(dg !== undefined ? { detail: dg } : {}) });
    }
  }
  const terminal: NormalizedEvent['eventKind'] = r.outcome === 'EXITED' && r.exitCode === 0 ? 'run_completed' : r.outcome === 'CANCELLED' ? 'run_cancelled' : 'run_failed';
  events.push(NormalizedEventV1Schema.parse({
    schemaVersion: 1, eventId: `evt.${inv.runId}.${events.length + 1}`, runId: inv.runId, projectId: inv.projectId, pluginId: inv.pluginId,
    timestamp: ts, eventKind: terminal,
    payload: { sequence: events.length + 1, processOutcome: r.outcome, exitCode: r.exitCode, eventsDropped: dropped, unparsedLines, ...(terminal === 'run_failed' && r.stderrUtf8.length > 0 ? { stderrTail: maskDiag(r.stderrUtf8.slice(-1200), 500) } : {}) },
    ...(session ? { nativeSessionId: session } : {}),
  }));
  return { events, finalMessage, unparsedLines };
}
