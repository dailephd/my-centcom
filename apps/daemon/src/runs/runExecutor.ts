import type { AuthorizedInvocation, CancelReceipt, GitWorkingTreeStateV1, NormalizedEvent, RunLifecycleState, RunReceipt } from '@my-centcom/contracts';
import { validatedPath } from './durableIntentCoordinator.js';
import type { ExecutionTelemetry, RunTelemetryHandle } from '../storage/executionTelemetry.js';
import type { GitObservationRow, LifecycleStateName, OutputEventRow, RunOutcomeInput, SqliteLedger } from '../storage/sqliteLedger.js';

/**
 * C05 run executor (SW-051): executes ONE already approved (QUEUED) run, exactly once, through an injected driver port.
 *
 * Ordering invariants, each enforced here or in the C09 transaction this module drives:
 *  1. No process before durable intent: the C04 identity is prepared and the BEFORE Git state observed first (no process), then one
 *     BEGIN IMMEDIATE transaction re-reads the committed run, re-checks the C03 grant (revocation is honored at launch time), refuses a
 *     busy project or a run that was ever launched, and commits QUEUED -> STARTING with the single launch record. Only then is the
 *     driver invoked.
 *  2. Never relaunch: a run id has at most one launch record; any state other than QUEUED is refused. After a restart, the existing
 *     startup reconciliation turns STARTING/RUNNING/CANCEL_REQUESTED into UNKNOWN, which this module never executes.
 *  3. Cancel intent first: cancel() persists CANCEL_REQUESTED before signalling the driver; the terminal state is decided from the
 *     observed process evidence (confirmed tree termination -> CANCELLED; completion that won the race -> COMPLETED, flagged; anything
 *     unconfirmed -> UNKNOWN).
 *  4. Truthful outcome: process outcome and validation are separate; validation is always NOT_VERIFIED here. An exit code of zero
 *     is COMPLETED only when the supervised tree was positively confirmed gone and the restricted identity was verified.
 * Provider flags, parsing and process creation live behind the driver port; this module has no process capability of its own.
 */

/** Structural port to the selected C06 driver (no import of any runtime module). */
export interface ExecutionDriverPort {
  readonly pluginId: string;
  readonly executionIdentity: string;
  /** SW-068 (optional): provider output profile, and the incremental evidence sink attachment used for execution telemetry. */
  readonly outputProfile?: string;
  attachObserver?(runId: string, observer: ExecutionObserverPort): void;
  prepare(runId: string, operationId: string): Promise<
    | { ok: true; plan: { manifestFingerprint: string; executableSha256: string; timeoutMs: number; executionIdentity: string; executionProfile?: 'TRUSTED_INSTALLED_CLI_CALLER'; inputTransport: 'ARGV' | 'STDIN' | 'NONE'; codeInputsSha256: string | null; effectClass?: string; maxOutputBytes?: number; argvTemplate?: readonly string[]; environmentNames?: readonly string[]; pinnedFiles?: Readonly<Record<string, string>> } }
    | { ok: false; code: string }
  >;
  invoke(request: AuthorizedInvocation): Promise<RunReceipt>;
  outcome(runId: string): Promise<DriverOutcomePort>;
  cancel(runId: AuthorizedInvocation['runId'], reason: string): Promise<CancelReceipt>;
}

export type DriverOutcomePort =
  | Readonly<{ kind: 'NOT_LAUNCHED'; code: string }>
  | Readonly<{
      kind: 'FINISHED';
      processOutcome: string;
      processLaunched: boolean;
      exitCode: number | null;
      treeTerminated: boolean | null;
      childTokenVerified: boolean;
      observedExecutionIdentity?: 'CALLER_TOKEN' | 'RESTRICTED_LOW_INTEGRITY' | null;
      callerTokenVerified?: boolean;
      outputValidated?: boolean;
      /** Trusted effect observation; does not replace the supervised process outcome. */
      effectsUncertain?: boolean;
      supervisionProtocol: string | null;
      stdoutSha256: string;
      stdoutBytes: number;
      stdoutTruncated: boolean;
      stderrBytes: number;
      stderrTruncated: boolean;
      stdinStatus: 'NOT_REQUESTED' | 'NOT_ATTEMPTED' | 'DELIVERED_EOF' | 'EARLY_EXIT' | 'ERROR';
      stdinBytesWritten: number | null;
      durationMs: number;
      finalMessage: string | null;
      unparsedLines?: number;
      events: readonly NormalizedEvent[];
    }>;

export interface LaunchAuthorizationPort {
  authorizeLaunch(principalId: string, projectId: string, pluginId: string, operationId: string): { grantId: string; consentBindingJson?: string } | undefined;
}

export interface GitObserverPort {
  observe(projectId: string, canonicalRoot: string): Promise<{ ok: true; state: GitWorkingTreeStateV1 } | { ok: false; code: string }>;
}

export type ExecuteResult =
  | { kind: 'NOT_FOUND' }
  | { kind: 'CONFLICT'; code: string }
  | { kind: 'FAILED_BEFORE_LAUNCH'; runId: string; lifecycleState: 'FAILED'; reason: string }
  | { kind: 'FINISHED'; runId: string; lifecycleState: LifecycleStateName; processOutcome: string; reason: string; finalMessage: string | null };

export type ExecutorCancelResult =
  | { kind: 'NOT_FOUND' }
  | { kind: 'CONFLICT'; code: string }
  | { kind: 'CANCEL_REQUESTED'; acknowledged: boolean; processTerminated: boolean };

const toGitRow = (r: { ok: true; state: GitWorkingTreeStateV1 } | { ok: false; code: string }, nowIso: string): GitObservationRow =>
  r.ok
    ? { status: 'OBSERVED', branch: r.state.branch, headCommit: r.state.headCommit, clean: r.state.clean, dirtyFiles: [...r.state.dirtyFiles], untrackedFiles: [...r.state.untrackedFiles], observedAt: r.state.observedAt }
    : { status: 'FAILED', failureCode: r.code, observedAt: nowIso };

type Hop = { state: RunLifecycleState; reason: string };

/** Pure classification of observed process evidence into lifecycle hops from the committed current state. Exported for tests. */
export function classifyOutcome(current: LifecycleStateName, o: DriverOutcomePort, requested: 'RESTRICTED_LOW_INTEGRITY' | 'CALLER_TOKEN' = 'RESTRICTED_LOW_INTEGRITY'): { hops: Hop[]; racing: boolean } {
  const cancelReq = current === 'CANCEL_REQUESTED';
  const run = (hops: Hop[]): Hop[] => (cancelReq ? hops : [{ state: 'RUNNING', reason: 'PROCESS_OBSERVED' }, ...hops]);
  if (o.kind === 'NOT_LAUNCHED') {
    return { hops: [cancelReq ? { state: 'CANCELLED', reason: 'CANCELLED_BEFORE_LAUNCH' } : { state: 'FAILED', reason: `NOT_LAUNCHED_${o.code}` }], racing: false };
  }
  if (!o.processLaunched) {
    if (o.processOutcome === 'CANCELLED') return { hops: cancelReq ? [{ state: 'CANCELLED', reason: 'CANCELLED_BEFORE_RESUME' }] : [{ state: 'FAILED', reason: 'CANCELLED_WITHOUT_INTENT' }], racing: false };
    return { hops: [{ state: 'FAILED', reason: `NOT_LAUNCHED_${o.processOutcome}` }], racing: false };
  }
  const identityConfirmed = requested === 'RESTRICTED_LOW_INTEGRITY' ? o.childTokenVerified && o.observedExecutionIdentity !== 'CALLER_TOKEN'
    : o.observedExecutionIdentity === 'CALLER_TOKEN' && o.callerTokenVerified === true && o.childTokenVerified === false;
  const confirmed = o.treeTerminated === true && o.supervisionProtocol === 'OK' && identityConfirmed;
  if (!confirmed) return { hops: [{ state: 'UNKNOWN', reason: identityConfirmed ? 'TREE_NOT_CONFIRMED' : 'IDENTITY_NOT_CONFIRMED' }], racing: false };
  if(requested==='CALLER_TOKEN'&&o.effectsUncertain===true)return {hops:[{state:'UNKNOWN',reason:'CLI_EFFECTS_UNCERTAIN'}],racing:false};
  if(requested==='CALLER_TOKEN'&&o.processOutcome==='EXITED'&&o.exitCode===0&&o.outputValidated===false)return {hops:run([{state:'FAILED',reason:'CLI_OUTPUT_INVALID'}]),racing:false};
  switch (o.processOutcome) {
    case 'EXITED':
      // SW-052: when stdin delivery was requested, a zero exit is NOT a completion unless every byte was written and EOF was signalled.
      if (o.exitCode === 0 && o.stdinStatus !== 'NOT_REQUESTED' && o.stdinStatus !== 'DELIVERED_EOF') return { hops: run([{ state: 'FAILED', reason: 'INPUT_NOT_DELIVERED_' + o.stdinStatus }]), racing: false };
      if (o.exitCode === 0) return cancelReq ? { hops: [{ state: 'COMPLETED', reason: 'COMPLETED_RACED_CANCEL' }], racing: true } : { hops: run([{ state: 'COMPLETED', reason: 'PROCESS_EXITED_ZERO' }]), racing: false };
      return { hops: run([{ state: 'FAILED', reason: 'PROCESS_EXITED_NONZERO' }]), racing: false };
    case 'CANCELLED':
      return { hops: cancelReq ? [{ state: 'CANCELLED', reason: 'CANCELLED_TREE_CONFIRMED' }] : [{ state: 'CANCEL_REQUESTED', reason: 'HOST_CLOSED' }, { state: 'CANCELLED', reason: 'CANCELLED_TREE_CONFIRMED' }], racing: false };
    case 'TIMEOUT':
    case 'OUTPUT_LIMIT_EXCEEDED':
    case 'INVALID_OUTPUT':
      return { hops: run([{ state: 'FAILED', reason: o.processOutcome }]), racing: false };
    default:
      return { hops: [{ state: 'UNKNOWN', reason: `UNCLASSIFIED_${o.processOutcome}` }], racing: false };
  }
}

/** Structural evidence sink handed to the driver (identical in shape to the process host's observer; this module names no runtime module). */
export interface ExecutionObserverPort {
  lifecycle(stage: string, data?: Record<string, string | number | boolean | null>): void;
  chunk(stream: 'stdout' | 'stderr', bytes: Uint8Array): void;
}

export interface ExecutorTelemetryOptions {
  readonly telemetry?: ExecutionTelemetry;
  /**
   * SW-068 acceptance gate: when true the executor FAILS CLOSED - if execution telemetry cannot be written, no external process is launched (the run ends FAILED with
   * reason TELEMETRY_UNAVAILABLE before launch intent is committed, or NOT_LAUNCHED_TELEMETRY_UNAVAILABLE if it failed after it). Required for every real-CLI operation.
   */
  readonly requireTelemetry?: boolean;
  /** Trusted composition only. Existing Chrome/Codex executors omit this and remain restricted-only. */
  readonly executionProfile?: 'TRUSTED_INSTALLED_CLI_CALLER';
}

export class RunExecutor {
  private readonly inflight = new Set<string>();

  constructor(
    private readonly ledger: SqliteLedger,
    private readonly authority: LaunchAuthorizationPort,
    private readonly driver: ExecutionDriverPort,
    private readonly git: GitObserverPort,
    private readonly now: () => number = Date.now,
    private readonly tel: ExecutorTelemetryOptions = {}
  ) {}

  private iso(): string {
    return new Date(this.now()).toISOString();
  }

  async execute(principalId: string, runId: string): Promise<ExecuteResult> {
    const input = this.ledger.getRunExecutionInput(principalId, runId);
    if (!input) return { kind: 'NOT_FOUND' };
    const { run } = input;
    if (run.lifecycleState !== 'QUEUED') return { kind: 'CONFLICT', code: 'NOT_QUEUED' };
    if (run.pluginId !== this.driver.pluginId) return { kind: 'CONFLICT', code: 'NO_DRIVER_FOR_PLUGIN' };
    if (this.inflight.has(runId)) return { kind: 'CONFLICT', code: 'ALREADY_EXECUTING' };
    this.inflight.add(runId);
    try {
      return await this.executeQueued(principalId, input);
    } finally {
      this.inflight.delete(runId);
    }
  }

  private async executeQueued(principalId: string, input: NonNullable<ReturnType<SqliteLedger['getRunExecutionInput']>>): Promise<ExecuteResult> {
    const { run, projectRoot } = input;
    const prep = await this.driver.prepare(run.runId, run.operationId); // no process
    const before = prep.ok ? await this.git.observe(run.projectId, projectRoot) : undefined; // no agent process
    const nowIso = this.iso();
    let telemetryReady = true;
    if (this.tel.requireTelemetry === true) {
      try { if (!this.tel.telemetry) throw new Error('NO_TELEMETRY'); this.tel.telemetry.assertWritable(); } catch { telemetryReady = false; }
    }
    let grantId: string | undefined;
    const committed = this.ledger.commitLaunch(principalId, run.runId, nowIso, (ctx) => {
      if (ctx.run.lifecycleState !== 'QUEUED') return { kind: 'REJECT', code: 'NOT_QUEUED' };
      if (ctx.alreadyLaunched) return { kind: 'REJECT', code: 'ALREADY_LAUNCHED' };
      if (ctx.otherActiveRunsOnProject > 0) return { kind: 'REJECT', code: 'WORKTREE_BUSY' };
      const promptOk = ctx.promptSnapshot !== undefined && ctx.promptSnapshot.sha256 === ctx.storedPromptSha256 && ctx.promptSnapshot.sha256 === input.promptSnapshotSha256;
      const fail = (reason: string, gitBefore?: GitObservationRow) => ({
        kind: 'FAIL' as const,
        states: validatedPath('QUEUED', [{ state: 'STARTING', reason: 'LAUNCH_EVALUATED' }, { state: 'FAILED', reason }]),
        ...(gitBefore ? { gitBefore } : {}),
      });
      const grant = this.authority.authorizeLaunch(ctx.run.principalId, ctx.run.projectId, ctx.run.pluginId, ctx.run.operationId);
      if (!grant) return fail('GRANT_DENIED_AT_LAUNCH');
      if (!prep.ok) return fail(`PREPARE_${prep.code}`);
      if (!telemetryReady) return fail('TELEMETRY_UNAVAILABLE');
      if (!promptOk) return fail(ctx.promptSnapshot === undefined ? 'PROMPT_SNAPSHOT_MISSING' : 'PROMPT_DIGEST_MISMATCH');
      const caller = this.tel.executionProfile === 'TRUSTED_INSTALLED_CLI_CALLER' && prep.plan.executionProfile === this.tel.executionProfile;
      const expectedIdentity = caller ? 'CALLER_TOKEN' : 'RESTRICTED_LOW_INTEGRITY';
      if (prep.plan.executionIdentity !== expectedIdentity || this.driver.executionIdentity !== expectedIdentity) return fail('IDENTITY_UNSUPPORTED');
      if (caller && !grant.consentBindingJson) return fail('TRUSTED_CLI_CONSENT_REQUIRED');
      if (!before || !before.ok) return fail('GIT_OBSERVATION_FAILED', before ? toGitRow(before, nowIso) : undefined);
      grantId = grant.grantId;
      return {
        kind: 'LAUNCH',
        states: validatedPath('QUEUED', [{ state: 'STARTING', reason: 'LAUNCH_INTENT_COMMITTED' }]),
        launch: {
          authorizationGrantId: grant.grantId,
          manifestFingerprint: prep.plan.manifestFingerprint,
          executableSha256: prep.plan.executableSha256,
          executionIdentity: expectedIdentity,
          executionProfile: caller ? 'TRUSTED_INSTALLED_CLI_CALLER' : 'RESTRICTED_CLI',
          consentBindingJson: caller ? grant.consentBindingJson : undefined,
          securityTier: 'PATH_CHECKS_ONLY',
          promptSha256: (ctx.promptSnapshot as { sha256: string }).sha256,
          promptBytes: (ctx.promptSnapshot as { bytes: number }).bytes,
          // SW-053: a fixed prompt-less command (transport NONE) records NULL; the ledger never claims a transport that did not carry the prompt.
          ...(prep.plan.inputTransport === 'NONE' ? {} : { inputTransport: prep.plan.inputTransport }),
          codeInputsSha256: prep.plan.codeInputsSha256,
        },
        gitBefore: toGitRow(before, nowIso),
      };
    });
    if (committed.kind === 'NOT_FOUND') return { kind: 'NOT_FOUND' };
    if (committed.kind === 'REJECTED') return { kind: 'CONFLICT', code: committed.code };
    if (committed.kind === 'FAILED') {
      const ev = this.ledger.getRunEvidence(run.runId).lifecycle;
      const failReason = ev[ev.length - 1]?.reason ?? 'FAILED';
      // SW-068: a failure BEFORE any process (invalid executable, denied grant, unavailable telemetry...) still leaves a classified evidence record when the store allows it.
      if (this.tel.telemetry) {
        try {
          const zero = '0'.repeat(64);
          const rt0 = this.tel.telemetry.begin({
            runId: run.runId, driver: this.driver.pluginId, outputProfile: this.driver.outputProfile ?? null, pluginId: run.pluginId, operationId: run.operationId,
            executableSha256: prep.ok ? prep.plan.executableSha256 : zero, manifestFingerprint: prep.ok ? prep.plan.manifestFingerprint : zero, prompt: '', config: { prelaunch: true, reason: failReason },
          });
          rt0.stage('FAILED_PRELAUNCH', { reason: failReason });
          rt0.finish({ lifecycleState: 'FAILED', observed: { kind: 'NOT_LAUNCHED', code: failReason } });
        } catch { /* no evidence store: the lifecycle reason above is still durable */ }
      }
      return { kind: 'FAILED_BEFORE_LAUNCH', runId: run.runId, lifecycleState: 'FAILED', reason: failReason };
    }
    if (!prep.ok || grantId === undefined) throw new Error('UNREACHABLE_LAUNCH_STATE');

    // ---- durable intent is committed; from here a process may exist ----
    const invocation = {
      schemaVersion: 1,
      runId: run.runId,
      projectId: run.projectId,
      pluginId: run.pluginId,
      operationId: run.operationId,
      authorizationGrantId: grantId,
      idempotencyKey: input.idempotencyKey,
      params: { prompt: input.promptText, promptSha256: input.promptSnapshotSha256 },
      workingDirectory: projectRoot,
      securityTier: 'PATH_CHECKS_ONLY',
      timeoutMs: prep.plan.timeoutMs,
      createdAt: this.iso(),
    } as unknown as AuthorizedInvocation;
    let observed: DriverOutcomePort;
    // SW-068: the evidence header is written BEFORE any external process can exist. When telemetry is required and cannot be written, nothing is launched.
    let rt: RunTelemetryHandle | undefined;
    let telemetryFailed = false;
    if (this.tel.telemetry) {
      try {
        const plan = prep.plan;
        rt = this.tel.telemetry.begin({
          runId: run.runId, driver: this.driver.pluginId, outputProfile: this.driver.outputProfile ?? null, pluginId: run.pluginId, operationId: run.operationId,
          executableSha256: plan.executableSha256, manifestFingerprint: plan.manifestFingerprint, prompt: input.promptText,
          config: {
            effectClass: plan.effectClass ?? null, executionProfile:plan.executionProfile??null, executionIdentity: plan.executionIdentity, securityTier: 'PATH_CHECKS_ONLY', timeoutMs: plan.timeoutMs, inputTransport: plan.inputTransport,
            argvTemplate: plan.argvTemplate ?? null, maxOutputBytes: plan.maxOutputBytes ?? null, promptBytes: Buffer.byteLength(input.promptText, 'utf8'), promptSha256: input.promptSnapshotSha256,
            codeInputsSha256: plan.codeInputsSha256, environmentNames: plan.environmentNames ?? null, pinnedFiles: plan.pinnedFiles ?? null,
          },
        });
      } catch { telemetryFailed = true; }
    }
    if (telemetryFailed && this.tel.requireTelemetry === true) {
      observed = { kind: 'NOT_LAUNCHED', code: 'TELEMETRY_UNAVAILABLE' };
    } else {
      try {
        if (rt && this.driver.attachObserver) { this.driver.attachObserver(run.runId, rt.observer); rt.stage('DRIVER_INVOKE_REQUESTED'); }
        await this.driver.invoke(invocation);
        observed = await this.driver.outcome(run.runId);
      } catch (e) {
        const code = typeof (e as { code?: unknown })?.code === 'string' ? (e as { code: string }).code : 'INVOKE_FAILED';
        observed = { kind: 'NOT_LAUNCHED', code };
        try { rt?.stage('FAILED_INVOKE', { code }); } catch { /* best-effort */ }
      }
    }
    const after = await this.git.observe(run.projectId, projectRoot);
    const endIso = this.iso();
    let summary: { state: LifecycleStateName; reason: string } | undefined;
    const recorded = this.ledger.commitRunOutcome(run.runId, endIso, (cur) => {
      if (cur.lifecycleState !== 'STARTING' && cur.lifecycleState !== 'CANCEL_REQUESTED') return { kind: 'REJECT', code: `STATE_${cur.lifecycleState}` };
      const { hops, racing } = classifyOutcome(cur.lifecycleState, observed, this.tel.executionProfile === 'TRUSTED_INSTALLED_CLI_CALLER' ? 'CALLER_TOKEN' : 'RESTRICTED_LOW_INTEGRITY');
      const states = validatedPath(cur.lifecycleState, hops);
      summary = states[states.length - 1];
      const f = observed.kind === 'FINISHED' ? observed : undefined;
      const outcome: RunOutcomeInput = {
        processOutcome: f ? f.processOutcome : 'NOT_LAUNCHED',
        processLaunched: f ? f.processLaunched : false,
        exitCode: f ? f.exitCode : null,
        treeTerminated: f ? f.treeTerminated : null,
        childTokenVerified: f ? f.childTokenVerified : false,
        observedExecutionIdentity: f?.observedExecutionIdentity ?? (f?.childTokenVerified ? 'RESTRICTED_LOW_INTEGRITY' : null),
        callerTokenVerified: f?.callerTokenVerified ?? false,
        outputValidated: f?.outputValidated,
        effectsUncertain:f?.effectsUncertain,
        stdoutSha256: f ? f.stdoutSha256 : null,
        stdoutBytes: f ? f.stdoutBytes : null,
        stdoutTruncated: f ? f.stdoutTruncated : null,
        stderrBytes: f ? f.stderrBytes : null,
        stderrTruncated: f ? f.stderrTruncated : null,
        durationMs: f ? Math.round(f.durationMs) : null,
        finalMessage: f ? f.finalMessage : null,
        validationStatus: 'NOT_VERIFIED',
        cancellationRacing: racing,
        stdinStatus: f ? f.stdinStatus : null,
        stdinBytesWritten: f ? f.stdinBytesWritten : null,
      };
      const events: OutputEventRow[] = (f ? f.events : []).map((e) => ({
        eventId: e.eventId, eventKind: e.eventKind, payload: e.payload, ...(e.nativeSessionId ? { nativeSessionId: e.nativeSessionId } : {}), occurredAt: e.timestamp,
      }));
      return { kind: 'APPLY', states, outcome, events, gitAfter: toGitRow(after, endIso) };
    });
    if (recorded.kind === 'RECORDED' && summary && rt) {
      try {
        rt.stage('OUTCOME_COMMITTED', { state: summary.state, reason: summary.reason });
        const f = observed.kind === 'FINISHED' ? observed : undefined;
        rt.finish({
          lifecycleState: summary.state,
          observed: observed.kind === 'NOT_LAUNCHED' ? { kind: 'NOT_LAUNCHED', code: observed.code }
            : f ? { kind: 'FINISHED', processOutcome: f.processOutcome, processLaunched: f.processLaunched, exitCode: f.exitCode, treeTerminated: f.treeTerminated, childTokenVerified: f.childTokenVerified, observedExecutionIdentity:f.observedExecutionIdentity,callerTokenVerified:f.callerTokenVerified,outputValidated:f.outputValidated, stdinStatus: f.stdinStatus, hasFinalMessage: f.finalMessage !== null, unparsedLines: f.unparsedLines ?? 0 } : { kind: 'NONE' },
        });
      } catch { /* evidence finalization is best-effort; the recorded rows remain and the export recomputes */ }
    }
    if (recorded.kind !== 'RECORDED' || !summary) return { kind: 'CONFLICT', code: recorded.kind === 'REJECTED' ? recorded.code : 'NOT_FOUND' };
    return {
      kind: 'FINISHED',
      runId: run.runId,
      lifecycleState: summary.state,
      reason: summary.reason,
      processOutcome: observed.kind === 'FINISHED' ? observed.processOutcome : 'NOT_LAUNCHED',
      finalMessage: observed.kind === 'FINISHED' ? observed.finalMessage : null,
    };
  }

  /** Cancel of a run executing in THIS process: CANCEL_REQUESTED is committed before the driver is signalled. */
  async cancel(principalId: string, runId: string): Promise<ExecutorCancelResult> {
    if (!this.inflight.has(runId)) {
      return this.ledger.getRunForPrincipal(principalId, runId) ? { kind: 'CONFLICT', code: 'NOT_EXECUTING_HERE' } : { kind: 'NOT_FOUND' };
    }
    const res = this.ledger.applyDecision(principalId, runId, undefined, this.iso(), (run) => {
      if (run.lifecycleState === 'CANCEL_REQUESTED') return { kind: 'REPLAY' };
      if (run.lifecycleState === 'STARTING' || run.lifecycleState === 'RUNNING' || run.lifecycleState === 'WAITING_AGENT_APPROVAL') {
        return { kind: 'APPLY', states: validatedPath(run.lifecycleState, [{ state: 'CANCEL_REQUESTED', reason: 'USER_CANCEL_REQUESTED' }]) };
      }
      return { kind: 'REJECT', code: 'CONFLICT' };
    });
    if (res.kind === 'NOT_FOUND') return { kind: 'NOT_FOUND' };
    if (res.kind === 'REJECTED') return { kind: 'CONFLICT', code: res.code };
    const receipt = await this.driver.cancel(runId as AuthorizedInvocation['runId'], 'USER_CANCEL_REQUESTED');
    return { kind: 'CANCEL_REQUESTED', acknowledged: receipt.acknowledged, processTerminated: receipt.processTerminated };
  }
}
