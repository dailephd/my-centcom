import type { ExecutionClassification, ExecutionFailureCategory, TaskVerdict } from '@my-centcom/contracts';
import type { ExecutionEvidenceEventRow } from '../storage/sqliteLedger.js';

/**
 * C06 generic execution failure classifier (SW-068). It sees ONLY redacted evidence rows plus the process host's own facts; it never sees raw output, so the same
 * code classifies Codex, a future Claude driver and any custom CLI. Provider adapters contribute extra TEXT RULES through PROVIDER_RULES; the category set, the
 * precedence and the honesty rules below are the contract and do not change per provider:
 *  1. Host/supervisor facts (timeout, cancel, spawn failure, tree not confirmed, input not delivered) are OBSERVED_HOST_FACT.
 *  2. An error message in a structured event or on stderr that matches a rule is OBSERVED_ERROR_TEXT and names the cause (causeDetermined = true).
 *  3. Circumstantial patterns (a reconnect loop with no stated reason) are INFERRED and never claim a determined cause.
 *  4. A non-zero exit with nothing explanatory is PROCESS_EXIT_FAILURE with basis NOT_DETERMINED: the exit code is a fact, the reason is unknown.
 */

export interface TextRule { readonly id: string; readonly category: ExecutionFailureCategory; readonly test: RegExp; readonly basis?: 'OBSERVED_ERROR_TEXT' | 'INFERRED' }

const CODE = (n: string): string => `(?:http|status|code|error)\\W{0,4}(?:${n})\\b`;

/** Generic rules, in precedence order (an explicit limit or credential statement beats a transport symptom). */
export const GENERIC_TEXT_RULES: readonly TextRule[] = Object.freeze([
  { id: 'text:rate-or-usage-limit', category: 'RATE_OR_USAGE_LIMIT', test: new RegExp(`rate.?limit|usage limit|quota|too many requests|credits? (?:are )?(?:exhausted|required)|${CODE('429')}`, 'i') },
  { id: 'text:authentication', category: 'AUTHENTICATION_FAILURE', test: new RegExp(`not logged in|invalid (?:api )?key|token (?:is )?(?:expired|invalid|revoked)|(?:log|sign) ?in (?:again|required)|authentication (?:failed|required|error)|refresh token|${CODE('401')}|unauthori[sz]ed`, 'i') },
  { id: 'text:authorization', category: 'AUTHORIZATION_FAILURE', test: new RegExp(`forbidden|not entitled|plan does not include|not (?:allowed|permitted) to use|${CODE('403')}`, 'i') },
  { id: 'text:sandbox', category: 'SANDBOX_FAILURE', test: /sandbox (?:setup|helper|failed|error|unavailable|refused|startup)|failed to (?:start|create|set up) (?:the )?sandbox|command[- ]runner|CreateRestrictedToken|restricted token/i },
  { id: 'text:tls-certificate', category: 'NETWORK_OR_TLS_FAILURE', test: /certificate|\btls\b|\bssl\b|handshake|untrusted root|unable to get local issuer|self[- ]signed/i },
  { id: 'text:network', category: 'NETWORK_OR_TLS_FAILURE', test: /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|dns|could not resolve|connection (?:refused|reset|closed|timed out)|timed out connecting|network error|error sending request|unreachable|stream disconnected|os error 100(?:60|61|54)/i },
  { id: 'text:provider-rejection', category: 'PROVIDER_REJECTION', test: new RegExp(`invalid_request|model .{0,40}(?:not found|unsupported|not supported|unavailable)|unsupported (?:model|parameter|region)|overloaded|server error|bad gateway|service unavailable|${CODE('400|404|409|422|5\\d\\d')}`, 'i') },
  { id: 'text:reconnect-loop', category: 'NETWORK_OR_TLS_FAILURE', test: /reconnecting|retrying|retry(?:ing)? \d+\/\d+/i, basis: 'INFERRED' },
]);

/** Provider adapters add rules that are specific to one CLI's wording. Add a Claude or custom CLI by adding a key; nothing else in the architecture changes. */
export const PROVIDER_RULES: Readonly<Record<string, readonly TextRule[]>> = Object.freeze({
  'generic-json-v1': Object.freeze([]),
  'codex-exec-jsonl-v1': Object.freeze([
    { id: 'codex:windows-sandbox', category: 'SANDBOX_FAILURE', test: /windows sandbox|codex-windows-sandbox|sandbox selection/i },
    { id: 'codex:tls-validation', category: 'NETWORK_OR_TLS_FAILURE', test: /tls handshake or certificate validation failed|certificate validation failed/i },
    { id: 'codex:responses-ws', category: 'NETWORK_OR_TLS_FAILURE', test: /responses websocket|websocket (?:failed|handshake)/i },
  ] as readonly TextRule[]),
});

const SPAWN_EXE_INVALID = /not a valid win32|bad image|cannot find the file|ENOENT|EXECUTABLE_(?:CHANGED|MISMATCH)|digest/i;

export interface ClassifierInput {
  outputProfile: string | null;
  /** Final run lifecycle state as committed (FAILED, UNKNOWN, CANCELLED, COMPLETED), or undefined when the run was never finished (daemon died). */
  lifecycleState: string | undefined;
  /** Facts from the process host. NOT_LAUNCHED carries the driver/host code; FINISHED carries the observed process facts; NONE = nothing was observed. */
  observed: { kind: 'NONE' } | { kind: 'NOT_LAUNCHED'; code: string } | {
    kind: 'FINISHED'; processOutcome: string; processLaunched: boolean; exitCode: number | null; treeTerminated: boolean | null; childTokenVerified: boolean;
    observedExecutionIdentity?: 'CALLER_TOKEN' | 'RESTRICTED_LOW_INTEGRITY' | null; callerTokenVerified?: boolean; outputValidated?: boolean;
    stdinStatus: string | null; hasFinalMessage: boolean; unparsedLines: number;
  };
  events: readonly ExecutionEvidenceEventRow[];
  lastStage: string;
}

const make = (c: ExecutionFailureCategory | null, basis: ExecutionClassification['basis'], determined: boolean, rule: string, seq: number[], stage: string, detail: string | null): ExecutionClassification =>
  ({ category: c, basis, causeDetermined: determined, rule, evidenceSeq: seq.slice(0, 8), lastConfirmedStage: stage, providerDetail: detail === null ? null : detail.slice(0, 300) });

export function classifyExecution(i: ClassifierInput): ExecutionClassification {
  const stage = /^[A-Z][A-Z0-9_]{1,40}$/.test(i.lastStage) ? i.lastStage : 'UNKNOWN_STAGE';
  const rules = [...(i.outputProfile && PROVIDER_RULES[i.outputProfile] ? PROVIDER_RULES[i.outputProfile] : []), ...GENERIC_TEXT_RULES];
  const textEvents = i.events.filter((e) => e.kind === 'STDERR' || e.kind === 'STDOUT' || e.kind === 'PARSER');
  const findText = (only?: (r: TextRule) => boolean): { rule: TextRule; ev: ExecutionEvidenceEventRow } | undefined => {
    for (const r of rules) {
      if (only && !only(r)) continue;
      const ev = textEvents.find((e) => r.test.test(e.data));
      if (ev) return { rule: r, ev };
    }
    return undefined;
  };
  const o = i.observed;

  if (i.lifecycleState === 'CANCELLED') return make('CANCELLED', 'OBSERVED_HOST_FACT', true, 'host:cancelled', [], stage, null);
  if (o.kind === 'NOT_LAUNCHED') {
    const exe = /EXECUTABLE_CHANGED|EXECUTABLE_MISMATCH|PREPARE_EXECUTABLE|SCRIPT_UNPINNED|CODE_INPUT|CA_BUNDLE|ENV_INVALID/.test(o.code);
    return make(exe ? 'EXECUTABLE_INVALID' : 'PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true, `host:not-launched:${o.code}`.slice(0, 64), [], stage, o.code.slice(0, 60));
  }
  if (o.kind === 'NONE') {
    // Never finished and nothing observed: the daemon (or host) died while the process may still have existed.
    if (i.lifecycleState === 'UNKNOWN' || i.lifecycleState === undefined || i.lifecycleState === 'STARTING' || i.lifecycleState === 'RUNNING') return make('UNKNOWN_OUTCOME', 'OBSERVED_HOST_FACT', false, 'host:no-terminal-evidence', [], stage, null);
    return make('UNCLASSIFIED_FAILURE', 'NOT_DETERMINED', false, 'none:no-observation', [], stage, null);
  }

  // FINISHED
  if (o.processOutcome === 'TIMEOUT') return make('TIMEOUT', 'OBSERVED_HOST_FACT', true, 'host:timeout', [], stage, null);
  if (o.processOutcome === 'CANCELLED') return make('CANCELLED', 'OBSERVED_HOST_FACT', true, 'host:cancelled', [], stage, null);
  if (o.processOutcome === 'SPAWN_FAILED' || !o.processLaunched) {
    const bad = textEvents.find((e) => SPAWN_EXE_INVALID.test(e.data)) ?? i.events.find((e) => e.kind === 'LIFECYCLE' && SPAWN_EXE_INVALID.test(e.data));
    return bad ? make('EXECUTABLE_INVALID', 'OBSERVED_ERROR_TEXT', true, 'text:spawn-executable-invalid', [bad.seq], stage, bad.data)
      : make('PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true, 'host:spawn-failed', [], stage, null);
  }
  const identityVerified=i.outputProfile==='generic-json-v1'
    ? o.observedExecutionIdentity==='CALLER_TOKEN'&&o.callerTokenVerified===true&&o.childTokenVerified===false : o.childTokenVerified;
  if (o.processOutcome === 'SUPERVISION_FAILED' || i.lifecycleState === 'UNKNOWN' || o.treeTerminated !== true || !identityVerified) {
    return make('UNKNOWN_OUTCOME', 'OBSERVED_HOST_FACT', false, 'host:supervision-not-confirmed', [], stage, null);
  }
  if (o.processOutcome === 'OUTPUT_LIMIT_EXCEEDED') return make('EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true, 'host:output-limit', [], stage, null);

  if (o.exitCode === 0) {
    if (o.stdinStatus !== null && o.stdinStatus !== 'NOT_REQUESTED' && o.stdinStatus !== 'DELIVERED_EOF') return make('PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true, `host:stdin-${o.stdinStatus.toLowerCase()}`.slice(0, 64), [], stage, null);
    if(i.outputProfile==='generic-json-v1')return o.outputValidated===true
      ? make(null,'OBSERVED_HOST_FACT',true,'ok:bounded-cli-json',[],stage,null)
      : make('EVENT_PROTOCOL_ERROR','OBSERVED_HOST_FACT',true,'host:cli-output-invalid',[],stage,null);
    if (!o.hasFinalMessage) {
      const bad = textEvents.find((e) => e.kind === 'PARSER');
      return make('EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true, 'host:exit-0-without-final-message', bad ? [bad.seq] : [], stage, bad ? bad.data : null);
    }
    return make(null, 'OBSERVED_HOST_FACT', true, 'ok:exit-0-with-final-message', [], stage, null);
  }

  // Non-zero exit (or a signal): look for an explanation in what the CLI itself reported.
  const hit = findText();
  if (hit) {
    const inferred = hit.rule.basis === 'INFERRED';
    return make(hit.rule.category, inferred ? 'INFERRED' : 'OBSERVED_ERROR_TEXT', !inferred, hit.rule.id, [hit.ev.seq], stage, hit.ev.data);
  }
  if (o.stdinStatus !== null && o.stdinStatus !== 'NOT_REQUESTED' && o.stdinStatus !== 'DELIVERED_EOF') return make('PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true, `host:stdin-${o.stdinStatus.toLowerCase()}`.slice(0, 64), [], stage, null);
  const bad = textEvents.find((e) => e.kind === 'PARSER');
  if (bad && !o.hasFinalMessage && o.unparsedLines > 0) return make('EVENT_PROTOCOL_ERROR', 'OBSERVED_ERROR_TEXT', false, 'parser:invalid-events', [bad.seq], stage, bad.data);
  // A known exit code without a known reason is an observed FACT but NOT a diagnosis.
  return make('PROCESS_EXIT_FAILURE', 'NOT_DETERMINED', false, 'host:nonzero-exit-no-reason', [], stage, `exit=${o.exitCode}`);
}

/**
 * SW-071 TASK VERDICT. Provider wording for TOOL activity lives here, next to PROVIDER_RULES, and nowhere else. It reads only the redacted evidence rows, so it works for any
 * run (live, exported or recovered). A profile with no entry reports tool = NOT_OBSERVED, never a guessed success.
 *  - refusal : the CLI states it refused/rejected the tool request (for Codex: a router error "Rejected(...) blocked by policy", or a command item with status "declined");
 *  - completed: a finished command item whose status is "completed" and whose exit code is 0 (the command output text itself is never stored);
 *  - failed  : a finished command item that ran and failed (non-zero exit or status "failed").
 * Process, model, tool and answer stay separate; none is derived from another except that repositoryInspection needs a completed tool call AND a correct answer.
 */
export interface ToolRules {
  /** Matches a stderr/stdout evidence line that reports a refused or rejected tool request. */
  readonly refusal: readonly RegExp[];
  /** Matches a line that reports a tool request that was permitted but failed to run (not a policy refusal). */
  readonly toolError: RegExp;
  /** Matches an evidence line that is a FINISHED command/tool item (status and exit code are read from the same line). */
  readonly finishedItem: RegExp;
  /** Matches an evidence line that is a STARTED command/tool item (counted as requested when nothing finished it). */
  readonly startedItem: RegExp;
}

export const PROVIDER_TOOL_RULES: Readonly<Record<string, ToolRules>> = Object.freeze({
  'codex-exec-jsonl-v1': Object.freeze({
    refusal: Object.freeze([/createprocess\s*\{\s*message:\s*rejected/i, /rejected:\s*(?:blocked by policy|policy forbids)/i, /approval required by policy/i]),
    toolError: /exec_command failed/i,
    finishedItem: /"type":"item\.completed".*"type":"command_execution"|"type":"command_execution".*"type":"item\.completed"/,
    startedItem: /"type":"item\.started".*"type":"command_execution"|"type":"command_execution".*"type":"item\.started"/,
  }),
});

export interface VerdictInput {
  outputProfile: string | null;
  classification: ExecutionClassification | null;
  observed: ClassifierInput['observed'];
  events: readonly ExecutionEvidenceEventRow[];
  /** Task-answer correctness judged INDEPENDENTLY by the caller against ground truth it computed itself. Omit when it was not (or could not be) checked. */
  answerCorrect?: boolean;
  /**
   * SW-074: the INDEPENDENT verification of the project-read MCP audit (assessProjectReadAudit; hash-chain recomputed, reads matched to ground truth the model never saw). When present, MCP tool
   * outcomes are counted from it, never from model-visible text, and repository inspection is PROVEN only when its verdict is TOOL_PROVEN. A correct answer alone proves nothing.
   */
  mcp?: { allowedReads: number; refusals: number; verdict: string };
}

export function assessTaskVerdict(i: VerdictInput): TaskVerdict {
  const o = i.observed;
  const processDim: TaskVerdict['process'] = i.classification === null || o.kind === 'NONE' || o.kind === 'NOT_LAUNCHED' || i.classification.category === 'UNKNOWN_OUTCOME' ? 'NOT_OBSERVED'
    : i.classification.category === null ? 'SUCCEEDED' : 'FAILED';
  const modelDim: TaskVerdict['model'] = o.kind !== 'FINISHED' ? 'NOT_OBSERVED' : o.hasFinalMessage ? 'COMPLETED' : 'NO_FINAL_MESSAGE';
  const rules = i.outputProfile ? PROVIDER_TOOL_RULES[i.outputProfile] : undefined;
  const counts = { requested: 0, completed: 0, refused: 0, failed: 0 };
  const seq: number[] = [];
  const note = (n: number): void => { if (seq.length < 8) seq.push(n); };
  if (rules) {
    let started = 0;
    for (const e of i.events) {
      if (e.kind === 'STDERR' || e.kind === 'STDOUT' || e.kind === 'PARSER') {
        if (rules.refusal.some((r) => r.test(e.data))) { counts.refused += 1; note(e.seq); continue; }
        if (rules.toolError.test(e.data)) { counts.failed += 1; note(e.seq); continue; }
      }
      if (e.kind !== 'STDOUT') continue;
      if (rules.startedItem.test(e.data)) { started += 1; continue; }
      if (!rules.finishedItem.test(e.data)) continue;
      const status = /"status":"([a-z_]+)"/.exec(e.data)?.[1] ?? null;
      const exit = /"exit_code":(-?\d+)/.exec(e.data)?.[1];
      if (status === 'declined' || status === 'rejected') { counts.refused += 1; note(e.seq); }
      else if (status === 'completed' && (exit === undefined || exit === '0')) { counts.completed += 1; note(e.seq); }
      else { counts.failed += 1; note(e.seq); }
    }
    counts.requested = Math.max(started, counts.completed + counts.refused + counts.failed);
  }
  if (i.mcp) { counts.completed += i.mcp.allowedReads; counts.refused += i.mcp.refusals; counts.requested = Math.max(counts.requested, counts.completed + counts.refused + counts.failed); }
  const toolDim: TaskVerdict['tool'] = !rules && !i.mcp ? 'NOT_OBSERVED'
    : counts.requested === 0 ? (o.kind === 'FINISHED' ? 'NOT_REQUESTED' : 'NOT_OBSERVED')
    : counts.completed > 0 && counts.refused === 0 && counts.failed === 0 ? 'SUCCEEDED'
    : counts.completed > 0 ? 'PARTIAL'
    : counts.refused > 0 ? 'REFUSED' : counts.failed > 0 ? 'FAILED' : 'NOT_OBSERVED';
  const answer: TaskVerdict['answer'] = i.answerCorrect === undefined ? 'NOT_CHECKED' : i.answerCorrect ? 'CORRECT' : 'INCORRECT';
  const inspection: TaskVerdict['repositoryInspection'] = counts.completed > 0 && answer === 'CORRECT' && (!i.mcp || i.mcp.verdict === 'TOOL_PROVEN') ? 'PROVEN' : counts.completed === 0 && counts.refused > 0 ? 'REFUSED' : 'NOT_PROVEN';
  return { process: processDim, model: modelDim, tool: toolDim, answer, repositoryInspection: inspection, toolCounts: counts, toolEvidenceSeq: seq };
}

/**
 * SW-072 CODEX 0.167.0 UNMATCHED-COMMAND POLICY MODEL (provider knowledge; lives here with the other Codex wording).
 *
 * This mirrors, and is pinned against, `render_decision_for_unmatched_command_for_platform` in codex-rs/core/src/exec_policy.rs at tag rust-v0.167.0: a command that no exec-policy rule
 * matches is decided by this function. Conditions that held in the SW-070 run (each independently evidenced, see the SW-072 report): Windows host; Windows sandbox level DISABLED (no
 * `windows.sandbox` setting -> the sandbox log said "selection: disabled"); a managed permission profile with RESTRICTED filesystem access (`--sandbox read-only`); approval policy NEVER
 * (`codex exec` forces it for headless runs). Together they return FORBIDDEN, and the router reports "`<cmd>` rejected: blocked by policy" (a dangerous-command match would have printed
 * its own reason instead). This is the SOURCE-LEVEL explanation; it is a model, not a runtime trace, and it must be re-verified against the source when the pinned Codex build changes.
 */
export type CodexWindowsSandboxLevel = 'disabled' | 'unelevated' | 'elevated';
export type CodexApprovalPolicy = 'never' | 'on-request' | 'unless-trusted' | 'granular';
export type CodexFilesystemKind = 'restricted' | 'unrestricted' | 'external';
export type CodexUnmatchedDecision = 'allow' | 'prompt' | 'forbidden';

export interface CodexUnmatchedInput {
  windowsHost: boolean;
  sandboxLevel: CodexWindowsSandboxLevel;
  profileManaged: boolean;
  filesystem: CodexFilesystemKind;
  approval: CodexApprovalPolicy;
  /** True when Codex's own dangerous-command screening matched the command. */
  dangerousCommand: boolean;
  /** True when the model asked to run outside the sandbox (sandbox_permissions override). */
  requestsSandboxOverride?: boolean;
}

export function codexUnmatchedCommandDecision(i: CodexUnmatchedInput): CodexUnmatchedDecision {
  // "managed filesystem restrictions are only a policy shape when no platform sandbox backend exists to enforce them" (upstream comment); kept conservative.
  const restrictionsWithoutBackend = i.windowsHost && i.sandboxLevel === 'disabled' && i.profileManaged && i.filesystem === 'restricted';
  if (i.dangerousCommand || restrictionsWithoutBackend) return i.approval === 'never' ? 'forbidden' : 'prompt';
  switch (i.approval) {
    case 'never': return 'allow'; // relies on the sandbox for protection
    case 'unless-trusted': return 'prompt';
    case 'on-request': case 'granular':
      return i.filesystem === 'restricted' ? (i.requestsSandboxOverride ? 'prompt' : 'allow') : 'allow';
  }
}

/** What `codex exec <argv>` resolves to for the policy inputs above, from the reviewed argv alone (no config files exist in the isolated home; see SW-072). */
export function codexExecEffectivePolicy(argv: readonly string[]): { approval: CodexApprovalPolicy; sandboxLevel: CodexWindowsSandboxLevel; profileManaged: boolean; filesystem: CodexFilesystemKind } {
  const flag = (name: string): string | undefined => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
  let sandboxLevel: CodexWindowsSandboxLevel = 'disabled';
  for (let k = 0; k < argv.length - 1; k += 1) {
    if (argv[k] !== '-c') continue;
    const m = /^windows\.sandbox\s*=\s*"?(unelevated|elevated|disabled)"?$/.exec(argv[k + 1]);
    if (m) sandboxLevel = m[1] as CodexWindowsSandboxLevel;
  }
  const mode = flag('--sandbox') ?? flag('-s');
  const filesystem: CodexFilesystemKind = mode === 'danger-full-access' ? 'unrestricted' : 'restricted'; // read-only and workspace-write (the default) are restricted
  return { approval: 'never', sandboxLevel, profileManaged: mode !== 'danger-full-access', filesystem };
}

/** Predicted decision for an ordinary, non-dangerous, rule-unmatched command (such as a PowerShell Get-Content) under a reviewed argv on Windows. */
export const predictCodexUnmatchedCommand = (argv: readonly string[]): CodexUnmatchedDecision =>
  codexUnmatchedCommandDecision({ windowsHost: true, dangerousCommand: false, ...codexExecEffectivePolicy(argv) });

/**
 * SW-073 NESTED-SANDBOX STARTABILITY. Codex 0.167.0's legacy ("unelevated") Windows sandbox builds its inner token with
 * CreateRestrictedToken(DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED, restricting SIDs {capability SID, logon SID, Everyone}) from the CURRENT process token.
 * Windows rejects WRITE_RESTRICTED when that base token is already restricted (IsTokenRestricted = TRUE) with ERROR_INVALID_PARAMETER (87), for every SID set (proved by the SW-073
 * stage probe, tests/fixtures/sw073NestedSandboxProbe.cs, under the real supervisor identity and on controlled token shapes). Hence a Codex process whose token carries restricting SIDs
 * (the my-centcom RESTRICTED_LOW_INTEGRITY identity) cannot start the unelevated sandbox: structural, not a configuration or ACL problem. `elevated` is a different mechanism (sandbox
 * accounts created by an administrator-run setup) and is not modelled as startable here.
 */
export function codexInnerSandboxCanStart(i: { sandboxLevel: CodexWindowsSandboxLevel; outerTokenRestricted: boolean; outerCanWriteUserProfile?: boolean }): { canStart: boolean; reason: string } {
  if (i.sandboxLevel === 'disabled') return { canStart: true, reason: 'no inner sandbox requested' };
  if (i.sandboxLevel === 'unelevated') {
    // Two independent blockers, in the order Codex hits them. (1) With a read-only profile Codex applies a network block that creates "<Known-Folder user profile>/.sbx-denybin"
    // (dirs_next::home_dir, not the USERPROFILE variable); an identity that cannot write the real profile gets ERROR_ACCESS_DENIED (5). (2) The inner token needs an unrestricted base.
    const blockers: string[] = [];
    if (i.outerCanWriteUserProfile === false || (i.outerCanWriteUserProfile === undefined && i.outerTokenRestricted)) blockers.push('cannot create <user profile>/.sbx-denybin (ERROR_ACCESS_DENIED 5; the path comes from the Known Folder API and cannot be redirected by environment)');
    if (i.outerTokenRestricted) blockers.push('CreateRestrictedToken(WRITE_RESTRICTED) from an already-restricted token fails with ERROR_INVALID_PARAMETER (87)');
    return blockers.length ? { canStart: false, reason: blockers.join('; then ') } : { canStart: true, reason: 'the base token is unrestricted and the profile is writable' };
  }
  return { canStart: false, reason: 'elevated sandbox needs administrator-run machine setup (not authorized, not modelled as startable)' };
}
