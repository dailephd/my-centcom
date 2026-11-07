import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { z } from 'zod';

/**
 * SW-062 installation layout and pinned host configuration (single owner, shared by the setup CLI and the native bootstrap host).
 *
 * Everything lives inside the project root:
 *   <root>\.switchyard-data\private\                     verified private data root (DACL exactly {user, SYSTEM}); daemon ledger, logs, keys, run\
 *   <root>\.switchyard-data\private\install\host-config.json   pinned host configuration + DPAPI-protected installation secret + HMAC over the config
 *   <root>\.switchyard-data\private\native-host\         Chrome native messaging host manifest (allowed_origins = exactly ONE extension) and its launcher
 *   <root>\.switchyard-data\centcom-extension\            the installed (pinned-key) extension build that the user loads once
 */

export const HOST_VERSION = '0.3.0-sw062';
export const INSTALL_DIR = 'install';
export const HOST_CONFIG_FILE = 'host-config.json';
export const NATIVE_HOST_DIR = 'native-host';
export const HOST_LAUNCHER_FILE = 'centcom-native-host.cmd';
export const EXTENSION_INSTALL_DIR = join('.switchyard-data', 'centcom-extension');
export const CHROME_NATIVE_HOSTS_KEY = 'HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts';

const Sha = z.string().regex(/^[a-f0-9]{64}$/);
const Abs = z.string().min(3).max(1024).refine((p) => /^[A-Za-z]:\\/.test(p) || p.startsWith('/'), 'absolute path');

export const HostConfigV1Schema = z.strictObject({
  schemaVersion: z.literal(1),
  hostVersion: z.string().max(32),
  installationId: z.string().regex(/^inst\.[A-Za-z0-9_-]{8,64}$/),
  extensionId: z.string().regex(/^[a-p]{32}$/),
  extensionOrigin: z.string().regex(/^chrome-extension:\/\/[a-p]{32}$/),
  projectRoot: Abs,
  dataRoot: Abs,
  nodeExe: Abs,
  nodeSha256: Sha,
  daemonEntry: Abs,
  daemonTreeSha256: Sha,
  approvedProject: z.strictObject({ projectId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/), root: Abs }).nullable(),
  devSmokeProfiles: z.boolean(),
  protectedSecretB64: z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/).max(8192),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
  configMac: Sha,
});
export type HostConfigV1 = z.infer<typeof HostConfigV1Schema>;

export interface InstallPaths {
  projectRoot: string;
  dataRoot: string;
  installDir: string;
  hostConfig: string;
  nativeHostDir: string;
  hostManifest: string;
  hostLauncher: string;
  extensionDir: string;
  daemonEntry: string;
  nativeHostEntry: string;
}

export function installPaths(projectRoot: string, dataRoot = join(projectRoot, '.switchyard-data', 'private'), hostName = 'com.my_centcom.bridge'): InstallPaths {
  const installDir = join(dataRoot, INSTALL_DIR);
  const nativeHostDir = join(dataRoot, NATIVE_HOST_DIR);
  return {
    projectRoot, dataRoot, installDir,
    hostConfig: join(installDir, HOST_CONFIG_FILE),
    nativeHostDir,
    hostManifest: join(nativeHostDir, `${hostName}.json`),
    hostLauncher: join(nativeHostDir, HOST_LAUNCHER_FILE),
    extensionDir: join(projectRoot, EXTENSION_INSTALL_DIR),
    daemonEntry: join(projectRoot, 'apps', 'daemon', 'dist', 'bootstrap', 'main.js'),
    nativeHostEntry: join(projectRoot, 'apps', 'daemon', 'dist', 'transports', 'native', 'nativeHost.js'),
  };
}

export const sha256File = (p: string): string => createHash('sha256').update(readFileSync(p)).digest('hex');

/** Canonical JSON of the config without its MAC (stable key order). */
export function canonicalConfig(c: Omit<HostConfigV1, 'configMac'> | HostConfigV1): string {
  const { configMac: _omit, ...rest } = c as HostConfigV1;
  void _omit;
  return JSON.stringify(Object.keys(rest).sort().reduce<Record<string, unknown>>((o, k) => { o[k] = (rest as Record<string, unknown>)[k]; return o; }, {}));
}

/** The config MAC is keyed with the installation secret: changing any pinned field (an executable path, a digest, the origin) without the secret is detected. */
export const configMac = (secret: string, c: Omit<HostConfigV1, 'configMac'> | HostConfigV1): string =>
  createHmac('sha256', Buffer.from(secret, 'utf8')).update(canonicalConfig(c), 'utf8').digest('hex');

export function macMatches(secret: string, c: HostConfigV1): boolean {
  const a = Buffer.from(configMac(secret, c), 'hex');
  const b = Buffer.from(c.configMac, 'hex');
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Digest over the code the host would start: every file of the compiled daemon and contracts trees plus their package manifests (sorted relative path +
 * content digest). Rebuilding or editing any of it changes the digest, which the host treats as an update that needs one re-consent (`centcom update`).
 * Third-party packages in node_modules are NOT covered (stated limitation).
 */
/**
 * SW-065: the identity of the extension SOURCES that a secure build would bundle (12 hex). Must equal apps/extension/scripts/build.mjs extensionSourceId(),
 * which stamps it into the built manifest as version_name "<version> build <id>". Comparing the two tells whether the installed build is current.
 */
export function extensionSourceId(projectRoot: string): string {
  const ext = join(projectRoot, 'apps', 'extension');
  const files: string[] = [join(ext, 'manifest.secure.json'), join(ext, 'scripts', 'build.mjs')];
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else if (e.isFile()) files.push(p); }
  };
  walk(join(ext, 'src'));
  walk(join(projectRoot, 'packages', 'contracts', 'src'));
  const h = createHash('sha256');
  for (const f of files.map((p) => ({ p, rel: relative(projectRoot, p).split(sep).join('/') })).sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))) {
    // CRLF is hashed as LF: a Git checkout with autocrlf must not make an identical source look like a different build
    h.update(`${f.rel}\n${createHash('sha256').update(Buffer.from(readFileSync(f.p).toString('latin1').replace(/\r\n/g, '\n'), 'latin1')).digest('hex')}\n`);
  }
  return h.digest('hex').slice(0, 12);
}

/** The build id stamped into a built extension's manifest (version_name "<version> build <id>"), or undefined for an unstamped (pre-SW-065) build. */
export function builtExtensionId(manifestJson: string): string | undefined {
  try { return /\bbuild ([a-f0-9]{12})$/.exec(String((JSON.parse(manifestJson) as { version_name?: unknown }).version_name ?? ''))?.[1]; } catch { return undefined; }
}

export function daemonTreeDigest(projectRoot: string): string {
  const roots = [join(projectRoot, 'apps', 'daemon', 'dist'), join(projectRoot, 'packages', 'contracts', 'dist')];
  const files: string[] = [join(projectRoot, 'apps', 'daemon', 'package.json'), join(projectRoot, 'packages', 'contracts', 'package.json')];
  const walk = (d: string): void => {
    if (!existsSync(d)) return;
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && !lstatSync(p).isSymbolicLink() && !e.name.endsWith('.map') && !e.name.endsWith('.tsbuildinfo')) files.push(p);
    }
  };
  for (const r of roots) walk(r);
  const h = createHash('sha256');
  for (const f of files.map((p) => ({ p, rel: relative(projectRoot, p).split(sep).join('/') })).sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))) {
    h.update(`${f.rel}\n${existsSync(f.p) ? sha256File(f.p) : 'MISSING'}\n`);
  }
  return h.digest('hex');
}

/** Digest of every file of the installed extension build (tamper / version check for the self-test). */
export function extensionTreeDigest(extDir: string): string {
  const files: string[] = [];
  const walk = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p); else if (e.isFile()) files.push(p);
    }
  };
  walk(extDir);
  const h = createHash('sha256');
  for (const rel of files.map((p) => relative(extDir, p).split(sep).join('/')).sort()) h.update(`${rel}\n${sha256File(join(extDir, rel))}\n`);
  return h.digest('hex');
}

/** Chrome's extension id for a manifest "key": the first 128 bits of SHA-256(DER SubjectPublicKeyInfo), each hex digit mapped 0-f -> a-p. */
export function extensionIdFromPublicKeyDer(der: Buffer): string {
  return createHash('sha256').update(der).digest('hex').slice(0, 32).split('').map((c) => String.fromCharCode('a'.charCodeAt(0) + parseInt(c, 16))).join('');
}

/** The Chrome native messaging host manifest: exactly one allowed origin, never a wildcard. */
export function hostManifestJson(hostName: string, launcherPath: string, extensionId: string): string {
  return `${JSON.stringify({ name: hostName, description: 'my-centcom local bootstrap bridge (connects the extension to the local daemon; no shell, no file access)', path: launcherPath, type: 'stdio', allowed_origins: [`chrome-extension://${extensionId}/`] }, null, 2)}\n`;
}

/** The launcher Chrome starts (hidden, by Chrome). Fixed program and arguments; the only variable part Chrome appends is its own origin argument. */
export function hostLauncherCmd(nodeExe: string, hostEntry: string, hostConfig: string): string {
  for (const p of [nodeExe, hostEntry, hostConfig]) if (/["%^&|<>\r\n]/.test(p)) throw new Error('UNSAFE_PATH_CHARACTER');
  return `@echo off\r\n"${nodeExe}" "${hostEntry}" --config "${hostConfig}" %*\r\n`;
}
