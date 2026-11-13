import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, join, normalize, relative, sep } from 'node:path';
import { InstalledGatewayConfigurationSchema } from '@my-centcom/contracts';
import { verifyPrivateDescendant } from './privateDataRoot.js';
import { unprotectPowerShellSecret } from '../storage/protectedSecrets.js';
import { createOAuthTokenVerifier } from '../projects/oauthTokenVerifier.js';

export class GatewayConfigurationError extends Error { constructor() { super('GATEWAY_CONFIGURATION_INVALID'); } }
/** Refuse links, aliases, oversized files, broad ACLs, path escapes and malformed input before use. */
export function readPrivateGatewayFile(dataRoot: string, name: string, maxBytes = 32768): Buffer {
  try {
    if (!/^[A-Za-z0-9_./-]+$/.test(name) || name.split('/').some(p => p === '..' || !p)) throw new Error();
    const file = join(dataRoot, name); const rel = relative(dataRoot, file);
    if (rel.startsWith('..') || rel.split(sep).length > 6) throw new Error();
    let cursor = dataRoot;const paths:string[]=[];
    for (const part of rel.split(sep)) { cursor=join(cursor,part);paths.push(cursor); if (lstatSync(cursor).isSymbolicLink() || realpathSync.native(cursor).toLowerCase() !== normalize(cursor).toLowerCase()) throw new Error(); }
    verifyPrivateDescendant(dataRoot,paths);
    const stat = lstatSync(file); if (!stat.isFile() || stat.nlink !== 1 || stat.size > maxBytes || stat.size < 1) throw new Error();
    return readFileSync(file);
  } catch { throw new GatewayConfigurationError(); }
}

/** Called only after the existing production private-data-root check. Absent/disabled starts no ingress. */
export async function loadInstalledGateway(dataRoot: string) {
  if (!existsSync(join(dataRoot, 'gateway.json'))) return undefined;
  try {
    const config = InstalledGatewayConfigurationSchema.parse(JSON.parse(readPrivateGatewayFile(dataRoot,'gateway.json').toString('utf8')));
    if (!config.enabled) return undefined;
    const secret = unprotectPowerShellSecret(readPrivateGatewayFile(dataRoot, config.oauth.introspectionSecretFile));
    const auth = await createOAuthTokenVerifier(config.oauth, secret);
    return { verifier:auth.verifier, resourceMetadata:auth.metadata, tunnel:config.tunnel };
  } catch { throw new GatewayConfigurationError(); }
}

export function installedGatewayStatus(dataRoot:string): 'DISABLED'|'ENABLED'|'INVALID' {
  if(!existsSync(join(dataRoot,'gateway.json')))return 'DISABLED';
  try { return InstalledGatewayConfigurationSchema.parse(JSON.parse(readPrivateGatewayFile(dataRoot,'gateway.json').toString('utf8'))).enabled?'ENABLED':'DISABLED'; }
  catch{return 'INVALID';}
}
