/** Trusted issuer adapter boundary. No fixture verifier is shipped in production.
 * The adapter MUST cryptographically verify or introspect the credential, including
 * issuer-side revocation/epoch, before returning claims. Transport identity is not identity.
 */
export interface ValidatedRemoteIdentity {
  issuer: string;
  subject: string;
  audience: string;
  expiresAt: number;
  scopes: readonly string[];
  epoch: number;
  revocationChecked: true;
}
export interface RemoteTokenVerifier {
  readonly issuer: string;
  readonly audience: string;
  verify(token: string, requirements: { issuer: string; audience: string; now: number; requiredScopes: readonly string[]; signal: AbortSignal }): Promise<ValidatedRemoteIdentity | undefined>;
}
export interface RemotePrincipalContext extends ValidatedRemoteIdentity { principalId: string }

/** Bounded adapter call and independent claim checks. Missing configuration denies. */
export async function verifyRemoteToken(verifier: RemoteTokenVerifier | undefined, token: string | undefined, now: number, requiredScopes: readonly string[] = []): Promise<ValidatedRemoteIdentity | undefined> {
  if (!verifier || !token || token.length > 8192 || !verifier.issuer.startsWith('https://') || !verifier.audience || verifier.audience.length > 2048) return undefined;
  const abort = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<undefined>(resolve => { timer = setTimeout(() => { abort.abort(); resolve(undefined); }, 3000); timer.unref(); });
    const v = await Promise.race([verifier.verify(token, { issuer: verifier.issuer, audience: verifier.audience, now, requiredScopes, signal: abort.signal }), timeout]);
    if (!v || v.issuer !== verifier.issuer || v.audience !== verifier.audience || typeof v.subject !== 'string' || !v.subject || v.subject.length > 256 || !Number.isSafeInteger(v.epoch) || v.epoch < 0 || !Number.isFinite(v.expiresAt) || v.expiresAt <= now || v.revocationChecked !== true || !Array.isArray(v.scopes) || v.scopes.length > 32 || !v.scopes.every(s => typeof s === 'string' && s.length <= 128) || !requiredScopes.every(s => v.scopes.includes(s))) return undefined;
    return { ...v, scopes: [...v.scopes] };
  } catch { return undefined; } finally { if (timer) clearTimeout(timer); }
}
