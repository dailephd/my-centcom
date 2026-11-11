/**
 * C06 PROVIDER-SPECIFIC (Codex) MODEL COMPATIBILITY REGISTRY (SW-077). The ONLY place a Codex model slug is chosen for the MCP-only profile.
 *
 * Five different facts must never be conflated (a listing is not an entitlement):
 *   RECOGNIZED ...... the installed binary's bundled catalogue (`codex debug models`) contains the slug.
 *   ADVERTISED ...... a catalogue / backend list shows it (here: the account-scoped list the backend returned to `model/list` for the isolated sign-in).
 *   OFFICIAL ........ OpenAI documentation says the authentication method supports it.
 *   ENTITLED ........ this account may actually run inference with it. Provable ONLY by a successful inference request; a provider refusal proves the opposite.
 *   COMPATIBLE ...... its tool surface can be reduced to the reviewed MCP-only surface (verified offline against the pinned binary with a scripted endpoint).
 * `entitlement` below is therefore REFUSED_BY_PROVIDER or ACCEPTED_BY_PROVIDER ONLY when a real inference request was observed to be refused / accepted (SW-076, SW-078); everything else is UNVERIFIED.
 *
 * No automatic fallback: selection returns exactly the one SELECTED record. A model that the provider refused is marked UNSUPPORTED and can never be selected again;
 * choosing another model is a reviewed code change (a new SELECTED record plus a reviewed catalogue derivation), never a runtime decision.
 */

export type CodexModelStatus = 'UNSUPPORTED' | 'SELECTED' | 'CANDIDATE_NOT_REVIEWED';
export type CodexModelEntitlement = 'REFUSED_BY_PROVIDER' | 'ACCEPTED_BY_PROVIDER' | 'UNVERIFIED';

export interface CodexModelEvidence { readonly source: string; readonly observation: string }
export interface CodexModelRecord {
  readonly slug: string;
  readonly status: CodexModelStatus;
  readonly entitlement: CodexModelEntitlement;
  /** The vendor catalogue's tool mode for the slug (what the model would expose WITHOUT the reviewed override). */
  readonly vendorToolMode: 'classic' | 'code_mode_only';
  readonly recognizedByBinary: boolean;
  readonly advertisedByBackendListForThisSignIn: boolean;
  readonly evidence: readonly CodexModelEvidence[];
  readonly constraints: readonly string[];
}

/** Facts recorded about the environment in which the evidence was gathered. */
export const CODEX_COMPATIBILITY_CONTEXT = Object.freeze({
  codexVersion: '0.167.0', authMethod: 'ChatGPT sign-in (isolated CODEX_HOME)', recordedAt: '2026-11-09',
  discovery: 'codex app-server `model/list` (includeHidden) against the isolated sign-in: a NON-inference request answered by the backend; bundled catalogue via `codex debug models`',
});

const ADVERTISED = (slug: string): CodexModelEvidence => ({ source: 'codex app-server model/list (backend, isolated sign-in)', observation: `${slug} is returned for this sign-in` });

export const CODEX_MODEL_COMPATIBILITY: readonly CodexModelRecord[] = Object.freeze([
  {
    slug: 'gpt-5.5', status: 'UNSUPPORTED', entitlement: 'REFUSED_BY_PROVIDER', vendorToolMode: 'classic', recognizedByBinary: true, advertisedByBackendListForThisSignIn: false,
    evidence: [
      { source: 'SW-076 real invocation (consumed)', observation: "provider error: The 'gpt-5.5' model is not supported when using Codex with a ChatGPT account." },
      { source: 'OpenAI Codex models documentation', observation: 'GPT-5.5 stopped working in Codex with ChatGPT sign-in on 2026-10-14; API-key sessions are unaffected' },
      { source: 'codex app-server model/list (backend, isolated sign-in)', observation: 'gpt-5.5 is NOT in the account-scoped list although the bundled catalogue still lists it' },
    ],
    constraints: ['never selectable for ChatGPT authentication'],
  },
  {
    slug: 'gpt-6.1-sol', status: 'SELECTED', entitlement: 'ACCEPTED_BY_PROVIDER', vendorToolMode: 'code_mode_only', recognizedByBinary: true, advertisedByBackendListForThisSignIn: true,
    evidence: [
      ADVERTISED('gpt-6.1-sol'),
      { source: 'codex app-server model/list', observation: 'isDefault=true for this sign-in (the backend recommends it)' },
      { source: 'OpenAI Codex models documentation', observation: 'GPT-6.1 Sol is the documented replacement for GPT-5.5 on Plus/Pro/Business/Enterprise/Edu plans "where available"' },
      { source: 'openai/codex issue 49396', observation: 'some users get HTTP 400 "not supported with a ChatGPT account" for gpt-6.1-sol with an older CLI or without rollout access: entitlement is NOT proven by a listing' },
      { source: 'offline, pinned Codex 0.167.0 + scripted endpoint', observation: 'vendor entry exposes JavaScript exec + 6 collaboration tools (no flag removes them); the reviewed catalogue override reduces it to request_user_input + the MCP tools offered directly' },
      { source: 'SW-078 real invocation (consumed)', observation: 'PROVIDER ACCEPTED gpt-6.1-sol for this ChatGPT sign-in (entitlement observed: one successful inference, 16661 input / 121 output tokens). With search enabled the model called tool_search in the lite wire format and Codex 0.167.0 refused it (unsupported call: tool_searchtool_search_tool); the override therefore also disables supports_search_tool' },
    ],
    constraints: ['requires the reviewed MCP-only catalogue override (tool_mode, multi_agent_version, apply_patch_tool_type, experimental_supported_tools, supports_search_tool)', 'pinned to Codex 0.167.0: a Codex upgrade needs a new surface review', 'entitlement was proven for this sign-in by one accepted inference (SW-078); it can still change with plan or rollout'],
  },
  ...['gpt-6.1-terra', 'gpt-6-astra', 'gpt-6-sol', 'gpt-6-luna', 'gpt-5.6-sol', 'gpt-5.6-terra', 'gpt-5.6-luna'].map((slug): CodexModelRecord => ({
    slug, status: 'CANDIDATE_NOT_REVIEWED', entitlement: 'UNVERIFIED', vendorToolMode: 'code_mode_only', recognizedByBinary: true, advertisedByBackendListForThisSignIn: true,
    evidence: [ADVERTISED(slug)], constraints: ['no reviewed catalogue override: not selectable', 'listing is not entitlement'],
  })),
]);

export class ModelSelectionError extends Error {
  constructor(public readonly code: 'NO_SELECTED_MODEL' | 'MULTIPLE_SELECTED_MODELS' | 'SELECTED_MODEL_UNSUPPORTED', message: string) { super(`${code}: ${message}`); this.name = 'ModelSelectionError'; }
}

/** Exactly one reviewed SELECTED record, and never one the provider refused. Deterministic: no environment, no account state, no fallback. */
export function selectCodexModelForMcp(records: readonly CodexModelRecord[] = CODEX_MODEL_COMPATIBILITY): CodexModelRecord {
  const chosen = records.filter((r) => r.status === 'SELECTED');
  if (chosen.length === 0) throw new ModelSelectionError('NO_SELECTED_MODEL', 'no reviewed model is selected');
  if (chosen.length > 1) throw new ModelSelectionError('MULTIPLE_SELECTED_MODELS', 'selection must be unambiguous');
  if (chosen[0].entitlement === 'REFUSED_BY_PROVIDER') throw new ModelSelectionError('SELECTED_MODEL_UNSUPPORTED', `${chosen[0].slug} was refused by the provider`);
  return chosen[0];
}

export const CODEX_MCP_ONLY_MODEL: string = selectCodexModelForMcp().slug;

/** True when `slug` is known to be refused for this authentication method (used by classifiers and the gate to avoid re-trying a refused model). */
export const isRefusedModel = (slug: string): boolean => CODEX_MODEL_COMPATIBILITY.some((r) => r.slug === slug && r.entitlement === 'REFUSED_BY_PROVIDER');
