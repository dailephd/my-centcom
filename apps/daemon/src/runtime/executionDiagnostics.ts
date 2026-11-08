import type { ExecutionClassification, ExecutionFailureCategory } from '@my-centcom/contracts';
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
  if (o.processOutcome === 'SUPERVISION_FAILED' || i.lifecycleState === 'UNKNOWN' || o.treeTerminated !== true || !o.childTokenVerified) {
    return make('UNKNOWN_OUTCOME', 'OBSERVED_HOST_FACT', false, 'host:supervision-not-confirmed', [], stage, null);
  }
  if (o.processOutcome === 'OUTPUT_LIMIT_EXCEEDED') return make('EVENT_PROTOCOL_ERROR', 'OBSERVED_HOST_FACT', true, 'host:output-limit', [], stage, null);

  if (o.exitCode === 0) {
    if (o.stdinStatus !== null && o.stdinStatus !== 'NOT_REQUESTED' && o.stdinStatus !== 'DELIVERED_EOF') return make('PROCESS_START_FAILURE', 'OBSERVED_HOST_FACT', true, `host:stdin-${o.stdinStatus.toLowerCase()}`.slice(0, 64), [], stage, null);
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
