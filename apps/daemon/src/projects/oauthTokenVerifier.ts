import { GatewayOAuthConfigurationSchema, GATEWAY_READ_SCOPES, type GatewayOAuthConfiguration, type GatewayResourceMetadata } from '@my-centcom/contracts';
import type { RemoteTokenVerifier } from './remoteTokenVerifier.js';

export class OAuthConfigurationError extends Error { constructor() { super('OAUTH_CONFIGURATION_INVALID'); } }
/** HTTPS only, no redirects, bounded documents and deadline; transport injection is trusted/test-only. */
export async function boundedOAuthJson(url: string, init: RequestInit, transport: typeof fetch = fetch): Promise<Record<string, unknown>> {
  const response = await transport(url, { ...init, redirect: 'error', signal: init.signal ?? AbortSignal.timeout(2500) });
  if (!response.ok || !response.body || !response.headers.get('content-type')?.toLowerCase().includes('application/json')) throw new OAuthConfigurationError();
  const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  try { for (;;) { const {done, value} = await reader.read(); if (done) break; size += value.length; if (size > 65536) throw new OAuthConfigurationError(); chunks.push(value); } }
  finally { await reader.cancel().catch(() => undefined); }
  const value: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new OAuthConfigurationError();
  return value as Record<string, unknown>;
}

/** RFC7662 resource-server adapter. Never decodes an unverified token as identity. No positive-token cache. */
export async function createOAuthTokenVerifier(raw: GatewayOAuthConfiguration, secret: string, transport: typeof fetch = fetch): Promise<{verifier: RemoteTokenVerifier; metadata: GatewayResourceMetadata}> {
  const config = GatewayOAuthConfigurationSchema.parse(raw);
  const supportedScopes=[...GATEWAY_READ_SCOPES,...(config.executionScopes??[])];
  if (!secret || secret.length > 4096 || /[\r\n\0]/.test(secret)) throw new OAuthConfigurationError();
  const origin = new URL(config.issuer).origin;
  const endpoint = (value: unknown): value is string => {
    try { if (typeof value !== 'string') return false; const u = new URL(value); return u.protocol === 'https:' && u.origin === origin && !u.username && !u.password && !u.search && !u.hash; } catch { return false; }
  };
  if (!endpoint(config.discoveryUrl)) throw new OAuthConfigurationError();
  const discovery = await boundedOAuthJson(config.discoveryUrl, {headers: {accept: 'application/json'}}, transport);
  if (discovery.issuer !== config.issuer || !endpoint(discovery.introspection_endpoint) || !endpoint(discovery.authorization_endpoint) || !endpoint(discovery.token_endpoint)
      || !Array.isArray(discovery.code_challenge_methods_supported) || !discovery.code_challenge_methods_supported.includes('S256')
      || !Array.isArray(discovery.response_types_supported) || !discovery.response_types_supported.includes('code')
      || !Array.isArray(discovery.introspection_endpoint_auth_methods_supported) || !discovery.introspection_endpoint_auth_methods_supported.includes('client_secret_basic')) throw new OAuthConfigurationError();
  const introspection = discovery.introspection_endpoint;
  const basic = Buffer.from(`${encodeURIComponent(config.introspectionClientId)}:${encodeURIComponent(secret)}`).toString('base64');
  const verifier: RemoteTokenVerifier = {
    issuer: config.issuer, audience: config.resource,
    async verify(token, requirements) {
      try {
        if (requirements.issuer !== config.issuer || requirements.audience !== config.resource || token.length > 8192) return undefined;
        const claims = await boundedOAuthJson(introspection, {method:'POST', signal:requirements.signal,
          headers:{accept:'application/json', 'content-type':'application/x-www-form-urlencoded', authorization:`Basic ${basic}`},
          body:new URLSearchParams({token,token_type_hint:'access_token'}).toString()}, transport);
        const audiences = typeof claims.aud === 'string' ? [claims.aud] : claims.aud;
        const scopes = typeof claims.scope === 'string' && claims.scope.length <= 4096 ? claims.scope.split(' ').filter(Boolean) : [];
        // Some RFC7662 providers identify the credential class as access_token.
        // Never accept refresh/id tokens, even when their other claims match.
        if (claims.active !== true || claims.iss !== config.issuer || (claims.token_type !== 'Bearer' && claims.token_type !== 'access_token')
          || !Array.isArray(audiences) || audiences.length > 16 || !audiences.every(a => typeof a === 'string') || !audiences.includes(config.resource)
          || typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 256
          || typeof claims.exp !== 'number' || !Number.isSafeInteger(claims.exp) || claims.exp * 1000 <= requirements.now
          || (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || claims.nbf * 1000 > requirements.now))
          || scopes.length > 32 || scopes.some(s => s.length > 128) || !scopes.some(s => supportedScopes.includes(s as typeof supportedScopes[number]))
          || !requirements.requiredScopes.every(s => supportedScopes.includes(s as typeof supportedScopes[number]) && scopes.includes(s))) return undefined;
        // Epoch0 enrollment: a locally revoked principal remains refused by C03 until explicit trusted re-enrollment.
        return {issuer:config.issuer,subject:claims.sub,audience:config.resource,expiresAt:claims.exp*1000,scopes:scopes.filter(s=>supportedScopes.includes(s as typeof supportedScopes[number])),epoch:0,revocationChecked:true};
      } catch { return undefined; }
    },
  };
  return {verifier,metadata:{resource:config.resource,authorization_servers:[config.issuer],scopes_supported:supportedScopes,bearer_methods_supported:['header']}};
}
