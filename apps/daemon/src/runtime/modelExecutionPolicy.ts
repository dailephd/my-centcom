import type { ModelExecutionMode } from '@my-centcom/contracts';
export type ModelExecutionPolicy = { mode: 'STRICT_ISOLATED'; readiness: ReturnType<typeof modelExecutionReadiness> }
  | { mode: 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY'; authority: 'EXPLICIT_SCOPED_CONSENT'; isolation: 'NOT_ISOLATED' };
export function modelExecutionPolicy(mode: ModelExecutionMode = 'STRICT_ISOLATED'): ModelExecutionPolicy {
  if (mode !== 'STRICT_ISOLATED' && mode !== 'TRUSTED_LOCAL_CLI_PROPOSAL_ONLY') throw new Error('MODEL_MODE_INVALID');
  return mode === 'STRICT_ISOLATED' ? { mode, readiness: modelExecutionReadiness() } : { mode, authority: 'EXPLICIT_SCOPED_CONSENT', isolation: 'NOT_ISOLATED' };
}
/** C06 MODEL_EXECUTION readiness, independent of UNTRUSTED_TEST_EXECUTION.
 * There is deliberately no caller-supplied override or attestation consumer.
 * The reviewed SDK's empty capability list still yields an unidentified native
 * capability. Until its authority is established, presenting authentication to
 * this boundary cannot be approved. Never substitute the legacy shared token.
 */
export function modelExecutionReadiness(): { ready: false; code: 'MODEL_BOUNDARY_UNVERIFIED'; reasons: readonly string[] } {
  return { ready: false, code: 'MODEL_BOUNDARY_UNVERIFIED', reasons: [
    'NATIVE_CAPABILITY_AUTHORITY_UNIDENTIFIED',
    'ISOLATED_AUTHENTICATION_PRESENTATION_UNVERIFIED',
    'PROVIDER_SCOPED_NETWORK_ROUTE_UNVERIFIED',
  ] };
}
