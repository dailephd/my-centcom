import { InstalledCliRegistrations } from '../plugins/registry/installedCliRegistration.js';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { NATIVE_HOST_NAME, NativeResponseV1Schema, newCorrelationId, redactText } from '@my-centcom/contracts';
import { startSecureDaemon, type SecureDaemon } from './secureMain.js';
import { installedGatewayStatus, readPrivateGatewayFile } from './gatewayConfiguration.js';
import { assertOrInitializePrivateDataRoot } from './privateDataRoot.js';
import {
  CHROME_NATIVE_HOSTS_KEY, HOST_VERSION, HostConfigV1Schema, builtExtensionId, configMac, daemonTreeDigest, extensionIdFromPublicKeyDer, extensionSourceId, extensionTreeDigest, hostLauncherCmd,
  hostManifestJson, installPaths, macMatches, sha256File, type HostConfigV1, type InstallPaths,
} from './installLayout.js';
import { windowsDpapi, type Dpapi } from '../storage/protectedSecrets.js';
import { findGit } from '../runtime/provisionedExecution.js';
import { stageAgentBuild, StagingError } from '../runtime/trustedAgentStaging.js';
import { CaBundleError, stageCaBundle } from '../runtime/trustedCaBundle.js';
import { DatabaseSync } from 'node:sqlite';
import { LEDGER_SCHEMA_VERSION, SqliteLedger } from '../storage/sqliteLedger.js';
import { ExecutionTelemetry } from '../storage/executionTelemetry.js';
import { SECURE_DB_FILE_NAME } from './secureMain.js';

/**
 * SW-062 ONE user-invoked setup entrypoint:   npm run centcom -- <command> [options]
 *
 *   plan        (default) print exactly what `install` would do; changes nothing
 *   install     one-time trusted installation: pinned-key extension build, installation record + DPAPI-protected secret, native host manifest/launcher,
 *               approved project and RUN_CLICK read grants. The HKCU registration is applied ONLY with --register-native-host --consent.
 *   update      re-pin after a rebuild (daemon tree / node / extension); keeps the installation and its grants exactly as they were (never widened)
 *   status      redacted inventory (no secrets)
 *   selftest    isolated end-to-end check (own private test data root, benign reference operation, the REAL native host process); writes ONE report
 *   confirm     local confirmation of a pending higher-risk run (attended terminal only)
 *   stop        stop the background daemon of this installation
 *   uninstall   revoke the installation and remove host files; the HKCU key only with --consent. The ledger is kept (user data).
 *
 * Nothing here runs a model or a real agent CLI, touches ChatGPT, copies any credential, or writes outside the project root (the only OS change outside it is
 * the explicit, consented HKCU registry value). Every child process is hidden.
 */

export interface RegistryPort {
  query(key: string): string | undefined;
  set(key: string, value: string): void;
  remove(key: string): void;
}

const REG = (): string => join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'reg.exe');
const ICACLS = (): string => join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'icacls.exe');

export const windowsRegistry: RegistryPort = {
  query(key) {
    try {
      const out = execFileSync(REG(), ['query', key, '/ve'], { windowsHide: true, shell: false, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      const m = /REG_SZ\s+(.+)\s*$/m.exec(out);
      return m ? m[1].trim() : undefined;
    } catch { return undefined; }
  },
  set(key, value) { execFileSync(REG(), ['add', key, '/ve', '/t', 'REG_SZ', '/d', value, '/f'], { windowsHide: true, shell: false, stdio: 'ignore' }); },
  remove(key) { try { execFileSync(REG(), ['delete', key, '/f'], { windowsHide: true, shell: false, stdio: 'ignore' }); } catch { /* absent */ } },
};

export interface SetupDeps { dpapi: Dpapi; registry: RegistryPort; out: (line: string) => void; now: () => number }
export const productionSetupDeps = (): SetupDeps => ({ dpapi: windowsDpapi, registry: windowsRegistry, out: (l) => process.stdout.write(`${l}\n`), now: Date.now });

export class SetupError extends Error { constructor(public readonly code: string, public readonly action?: string) { super(code); this.name = 'SetupError'; } }

const HOST_KEY = `${CHROME_NATIVE_HOSTS_KEY}\\${NATIVE_HOST_NAME}`;
const BENIGN_PLUGIN = 'plugin.benign-smoke';
const BENIGN_OPERATION = 'op.echo';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const iso = (ms: number) => new Date(ms).toISOString();

export function projectRootFromHere(): string {
  return realpathSync.native(resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..'));
}

function grantRestrictedRead(dir: string): void {
  // S-1-5-12 = RESTRICTED: the restricted execution identity needs read access to the project it runs in and to the pinned benign script. Project-local only.
  execFileSync(ICACLS(), [dir, '/grant', '*S-1-5-12:(OI)(CI)(RX)'], { windowsHide: true, shell: false, stdio: 'ignore' });
}

/** A disposable Git project for the benign smoke operation, inside the project's runtime data (never the user's real repositories). */
export function createScratchProject(dir: string, opts: { grantRestrictedRead?: boolean } = {}): string {
  mkdirSync(dir, { recursive: true });
  const git = findGit();
  const g = (...a: string[]) => execFileSync(git, a, { cwd: dir, windowsHide: true, shell: false, stdio: 'ignore' });
  if (!existsSync(join(dir, '.git'))) {
    g('init', '-q');
    writeFileSync(join(dir, 'README.txt'), 'my-centcom disposable project for the benign read-only smoke operation. Contains no secrets.\n');
    g('add', 'README.txt');
    g('-c', 'user.name=my-centcom-setup', '-c', 'user.email=setup@my-centcom.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'disposable project');
  }
  // SW-077: fixtures that must prove the run-scoped view boundary create the project WITHOUT the restricted read grant (default unchanged: existing operators keep their behaviour).
  if (opts.grantRestrictedRead !== false) grantRestrictedRead(dir);
  return realpathSync.native(dir);
}

export function stageBenignScript(root: string, targetDir: string): string {
  mkdirSync(targetDir, { recursive: true });
  const src = join(root, 'apps', 'daemon', 'src', 'runtime', 'benign', 'referenceEcho.mjs');
  const dst = join(targetDir, 'referenceEcho.mjs');
  copyFileSync(src, dst);
  grantRestrictedRead(targetDir);
  return realpathSync.native(dst);
}

function requireBuilt(p: InstallPaths): void {
  for (const f of [p.daemonEntry, p.nativeHostEntry, join(p.projectRoot, 'packages', 'contracts', 'dist', 'index.js')]) {
    if (!existsSync(f)) throw new SetupError('BUILD_MISSING', 'Run `npm run build` first.');
  }
}

/** The extension key pair is generated once per installation; only the PUBLIC key is kept (an unpacked extension needs no private key). */
function loadOrCreateExtensionKey(p: InstallPaths): { publicKeyB64: string; extensionId: string } {
  const f = join(p.installDir, 'extension-key.json');
  if (existsSync(f)) {
    const k = JSON.parse(readFileSync(f, 'utf8')) as { publicKeyB64: string; extensionId: string };
    if (extensionIdFromPublicKeyDer(Buffer.from(k.publicKeyB64, 'base64')) !== k.extensionId) throw new SetupError('EXTENSION_KEY_INVALID', 'Remove the install directory and run install again.');
    return k;
  }
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const der = publicKey.export({ type: 'spki', format: 'der' });
  const k = { publicKeyB64: der.toString('base64'), extensionId: extensionIdFromPublicKeyDer(der) };
  writeFileSync(f, JSON.stringify(k, null, 2), { flag: 'wx' });
  return k;
}

function buildInstalledExtension(p: InstallPaths, publicKeyB64: string, outDir?: string): string {
  // outDir (API only, tests): a directory under .switchyard-dev/cache so a test never replaces the user's installed extension
  const target = outDir ? ['--secure', `--out-dir=${outDir}`, `--manifest-key=${publicKeyB64}`] : ['--secure', `--manifest-key=${publicKeyB64}`, '--install'];
  execFileSync(process.execPath, [join(p.projectRoot, 'apps', 'extension', 'scripts', 'build.mjs'), ...target], { windowsHide: true, shell: false, stdio: 'ignore' });
  return extensionTreeDigest(outDir ?? p.extensionDir);
}

function readHostConfig(p: InstallPaths): HostConfigV1 | undefined {
  if (!existsSync(p.hostConfig)) return undefined;
  const c = HostConfigV1Schema.safeParse(JSON.parse(readFileSync(p.hostConfig, 'utf8')));
  if (!c.success) throw new SetupError('HOST_CONFIG_INVALID', 'Run uninstall, then install again.');
  return c.data;
}

export function writeHostFiles(p: InstallPaths, cfg: Omit<HostConfigV1, 'configMac'>, secret: string): HostConfigV1 {
  mkdirSync(p.installDir, { recursive: true });
  mkdirSync(p.nativeHostDir, { recursive: true });
  const full: HostConfigV1 = { ...cfg, configMac: configMac(secret, cfg) };
  writeFileSync(p.hostConfig, `${JSON.stringify(full, null, 2)}\n`);
  writeFileSync(p.hostLauncher, hostLauncherCmd(cfg.nodeExe, p.nativeHostEntry, p.hostConfig));
  writeFileSync(p.hostManifest, hostManifestJson(NATIVE_HOST_NAME, p.hostLauncher, cfg.extensionId));
  return full;
}

function runtimeRecord(dataRoot: string): { port: number; pid: number } | undefined {
  try { const r = JSON.parse(readFileSync(join(dataRoot, 'run', 'daemon.json'), 'utf8')) as { port: number; pid: number }; process.kill(r.pid, 0); return r; } catch { return undefined; }
}

export interface InstallOptions {
  approvedProjectRoot?: string; createScratchProject?: boolean; projectId?: string; operations: Array<{ pluginId: string; operationId: string }>;
  devSmokeBenign?: boolean; grantDays?: number; registerNativeHost?: boolean; consent?: boolean; dataRoot?: string;
  /** API only (tests): build the installed extension here instead of .switchyard-data/centcom-extension. */
  extensionOutDir?: string;
}

/** install and update share this path; `update` requires an existing installation and never creates a new one. */
export async function install(root: string, o: InstallOptions, deps: SetupDeps, mode: 'install' | 'update' = 'install'): Promise<{ extensionId: string; installationId: string; extensionDir: string; registered: boolean }> {
  const p = installPaths(root, o.dataRoot);
  requireBuilt(p);
  if (runtimeRecord(p.dataRoot)) throw new SetupError('DAEMON_RUNNING', 'Stop it first: npm run centcom -- stop');
  const existing = readHostConfig(p);
  if (mode === 'update' && !existing) throw new SetupError('NOT_INSTALLED', 'Run npm run centcom -- install first.');

  mkdirSync(join(root, '.switchyard-data'), { recursive: true });
  assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: p.dataRoot });
  mkdirSync(p.installDir, { recursive: true });

  const devSmoke = o.devSmokeBenign === true || existing?.devSmokeProfiles === true;
  let approved = existing?.approvedProject ?? null;
  if (o.createScratchProject) approved = { projectId: o.projectId ?? 'project.scratch', root: createScratchProject(join(root, '.switchyard-data', 'scratch-project')) };
  else if (o.approvedProjectRoot) approved = { projectId: o.projectId ?? 'project.primary', root: realpathSync.native(o.approvedProjectRoot) };
  if (mode === 'install' && !approved) throw new SetupError('APPROVED_PROJECT_REQUIRED', 'Pass --approved-project-root <git repo> or --create-scratch-project.');

  const key = loadOrCreateExtensionKey(p);
  const origin = `chrome-extension://${key.extensionId}`;
  const extDigest = buildInstalledExtension(p, key.publicKeyB64, o.extensionOutDir);
  deps.out(`EXTENSION built at ${o.extensionOutDir ?? p.extensionDir} id=${key.extensionId} files-sha256=${extDigest.slice(0, 16)}...`);

  let daemon: SecureDaemon | undefined;
  let installationId: string; let secret: string;
  try {
    daemon = await startSecureDaemon({ projectRoot: root, dataRoot: p.dataRoot, ...(approved ? { approvedProject: approved } : {}), devSmokeProfiles: devSmoke, port: 0, dpapi: deps.dpapi });
    if (existing) {
      secret = deps.dpapi.unprotect(Buffer.from(existing.protectedSecretB64, 'base64')).toString('utf8');
      if (!macMatches(secret, existing)) throw new SetupError('HOST_CONFIG_TAMPERED', 'Investigate the install directory; run uninstall then install.');
      const inst = daemon.ledger.getInstallation(existing.installationId);
      if (!inst || inst.revokedAt !== null || inst.extensionOrigin !== origin) throw new SetupError('INSTALLATION_MISMATCH', 'Run uninstall, then install again.');
      installationId = existing.installationId;
      deps.out(`INSTALLATION kept ${installationId} (grants unchanged)`);
    } else {
      const created = daemon.authority.createInstallation(origin);
      installationId = created.installationId; secret = created.secret;
      deps.out(`INSTALLATION created ${installationId}`);
    }
    const inst = daemon.ledger.getInstallation(installationId)!;
    const ops = [...o.operations];
    if (o.devSmokeBenign) {
      const script = stageBenignScript(root, join(root, '.switchyard-data', 'benign'));
      try {
        await daemon.provisionedActions?.provisionOperation({ pluginId: BENIGN_PLUGIN, operationId: BENIGN_OPERATION, profileId: 'reference-script-stdin', executablePath: realpathSync.native(process.execPath), codeInputPath: script });
        deps.out(`PROVISIONED benign smoke ${BENIGN_PLUGIN}/${BENIGN_OPERATION} (dev-smoke reference script; no model, no network)`);
      } catch (e) {
        if (!/ALREADY_PROVISIONED/.test(String((e as Error).message))) throw e;
        deps.out(`PROVISIONED benign smoke already present`);
      }
      ops.push({ pluginId: BENIGN_PLUGIN, operationId: BENIGN_OPERATION });
    }
    if (approved) {
      const expires = new Date(deps.now() + (o.grantDays ?? 30) * 86_400_000);
      for (const op of ops) {
        try {
          daemon.authority.grantOperation(inst.principalId, approved.projectId, op.pluginId, op.operationId, 'read', expires, true, 'RUN_CLICK');
          deps.out(`GRANT ${approved.projectId} ${op.pluginId}/${op.operationId} effect=read consent=RUN_CLICK expires=${expires.toISOString()}`);
        } catch (e) {
          throw new SetupError('GRANT_REFUSED', `The operation ${op.pluginId}/${op.operationId} is not a verified read operation (${String((e as Error).message).slice(0, 60)}).`);
        }
      }
    }
  } finally {
    await daemon?.close();
  }
  const now = iso(deps.now());
  const cfg: Omit<HostConfigV1, 'configMac'> = {
    schemaVersion: 1, hostVersion: HOST_VERSION, installationId, extensionId: key.extensionId, extensionOrigin: origin, projectRoot: root, dataRoot: p.dataRoot,
    nodeExe: realpathSync.native(process.execPath), nodeSha256: sha256File(realpathSync.native(process.execPath)), daemonEntry: p.daemonEntry, daemonTreeSha256: daemonTreeDigest(root),
    approvedProject: approved, devSmokeProfiles: devSmoke, protectedSecretB64: deps.dpapi.protect(Buffer.from(secret, 'utf8')).toString('base64'),
    createdAt: existing?.createdAt ?? now, updatedAt: now,
  };
  writeHostFiles(p, cfg, secret);
  deps.out(`NATIVE HOST manifest ${p.hostManifest} allowed_origins=[${origin}/]`);
  let registered = false;
  if (o.registerNativeHost && o.consent) {
    deps.registry.set(HOST_KEY, p.hostManifest);
    registered = deps.registry.query(HOST_KEY) === p.hostManifest;
    deps.out(`REGISTRY ${registered ? 'SET' : 'FAILED'} ${HOST_KEY}`);
  } else {
    deps.out(`REGISTRY NOT_CHANGED (needs --register-native-host --consent). It would run: reg add "${HOST_KEY}" /ve /t REG_SZ /d "${p.hostManifest}" /f`);
  }
  return { extensionId: key.extensionId, installationId, extensionDir: o.extensionOutDir ?? p.extensionDir, registered };
}

export async function uninstall(root: string, o: { consent?: boolean; dataRoot?: string }, deps: SetupDeps): Promise<void> {
  const p = installPaths(root, o.dataRoot);
  if (runtimeRecord(p.dataRoot)) throw new SetupError('DAEMON_RUNNING', 'Stop it first: npm run centcom -- stop');
  const cfg = readHostConfig(p);
  if (cfg) {
    const d = await startSecureDaemon({ projectRoot: root, dataRoot: p.dataRoot, port: 0, dpapi: deps.dpapi, devSmokeProfiles: cfg.devSmokeProfiles });
    try { deps.out(`INSTALLATION ${d.authority.revokeInstallation(cfg.installationId) ? 'REVOKED' : 'ALREADY_REVOKED'} ${cfg.installationId}`); } finally { await d.close(); }
  }
  for (const f of [p.hostConfig, p.hostManifest, p.hostLauncher]) rmSync(f, { force: true });
  deps.out('HOST FILES removed (the ledger, logs and the extension key are kept as user data)');
  if (o.consent) { deps.registry.remove(HOST_KEY); deps.out(`REGISTRY ${deps.registry.query(HOST_KEY) === undefined ? 'REMOVED' : 'STILL_PRESENT'} ${HOST_KEY}`); }
  else deps.out(`REGISTRY NOT_CHANGED (needs --consent). It would run: reg delete "${HOST_KEY}" /f`);
}

export function status(root: string, deps: SetupDeps, dataRoot?: string): Record<string, string> {
  const p = installPaths(root, dataRoot);
  const s: Record<string, string> = {};
  let cfg: HostConfigV1 | undefined;
  try { cfg = readHostConfig(p); } catch (e) { s.hostConfig = (e as SetupError).code; }
  s.installed = cfg ? 'YES' : 'NO';
  if (cfg) {
    s.installationId = cfg.installationId; s.extensionId = cfg.extensionId; s.hostVersion = cfg.hostVersion; s.devSmokeProfiles = String(cfg.devSmokeProfiles);
    s.approvedProject = cfg.approvedProject ? cfg.approvedProject.projectId : 'NONE';
    s.daemonPinned = daemonTreeDigest(root) === cfg.daemonTreeSha256 ? 'MATCH' : 'CHANGED_RUN_UPDATE';
    s.nodePinned = existsSync(cfg.nodeExe) && sha256File(cfg.nodeExe) === cfg.nodeSha256 ? 'MATCH' : 'CHANGED';
  }
  const reg = deps.registry.query(HOST_KEY);
  s.registry = reg === undefined ? 'NOT_REGISTERED' : reg === p.hostManifest ? 'REGISTERED' : 'REGISTERED_ELSEWHERE';
  s.hostManifest = existsSync(p.hostManifest) ? 'PRESENT' : 'ABSENT';
  // SW-065: PRESENT alone let a stale build pass for the current one. CURRENT = the installed files were built from this source tree; Chrome still runs
  // what it last LOADED, so after `update` the extension must be reloaded in chrome://extensions (the panel shows the build it is running).
  const mf = join(p.extensionDir, 'manifest.json');
  if (!existsSync(mf)) s.extensionBuild = 'ABSENT';
  else {
    const built = builtExtensionId(readFileSync(mf, 'utf8'));
    s.extensionBuild = built === extensionSourceId(root) ? `CURRENT build=${built}` : `STALE_RUN_UPDATE installed=${built ?? 'UNSTAMPED'} source=${extensionSourceId(root)}`;
  }
  const rt = runtimeRecord(p.dataRoot);
  s.daemon = rt ? `RUNNING port=${rt.port}` : 'NOT_RUNNING';
  s.gatewayConfiguration=installedGatewayStatus(p.dataRoot);
  s.gateway='NOT_RUNNING';s.tunnel='NOT_RUNNING';s.remoteDelivery='NOT_VERIFIED';
  if(rt){
    try {
      const runtime=JSON.parse(readPrivateGatewayFile(p.dataRoot,'run/daemon.json').toString('utf8'));
      if(runtime.pid===rt.pid&&Number.isInteger(runtime.gatewayPort))s.gateway=`RUNNING port=${runtime.gatewayPort}`;
      const tunnel=JSON.parse(readPrivateGatewayFile(p.dataRoot,'run/tunnel-runtime.json').toString('utf8'));
      if(tunnel.daemonPid===rt.pid&&['STARTING','LOCAL_READY','OFFLINE','STOPPED'].includes(tunnel.state))s.tunnel=tunnel.state;
    }catch{/* stale/absent/untrusted runtime evidence is never live connection proof */}
  }
  return s;
}

export function stop(root: string, deps: SetupDeps, dataRoot?: string): boolean {
  const rt = runtimeRecord(installPaths(root, dataRoot).dataRoot);
  if (!rt) { deps.out('DAEMON NOT_RUNNING'); return false; }
  try { process.kill(rt.pid); } catch { /* gone */ }
  deps.out(`DAEMON STOPPED pid=${rt.pid}`);
  return true;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------
// self-test
// ---------------------------------------------------------------------------------------------------------------------------------------------

type StageStatus = 'PASS' | 'FAIL' | 'NOT_RUN' | 'INFO';
export interface SelfTestReport { correlationId: string; stages: Array<{ stage: string; status: StageStatus; detail: string; ms: number }>; ok: boolean; reportPath: string }

function httpJson(port: number, path: string, body: unknown, headers: Record<string, string> = {}, timeoutMs = 30000): Promise<{ status: number; json: Record<string, unknown> }> {
  return new Promise((resolveP, reject) => {
    const data = Buffer.from(JSON.stringify(body));
    const req = request({ host: '127.0.0.1', port, path, method: 'POST', headers: { 'content-type': 'application/json', 'content-length': data.length, ...headers }, timeout: timeoutMs }, (res) => {
      const c: Buffer[] = []; res.on('data', (d: Buffer) => c.push(d));
      res.on('end', () => { try { resolveP({ status: res.statusCode ?? 0, json: JSON.parse(Buffer.concat(c).toString('utf8')) as Record<string, unknown> }); } catch (e) { reject(e); } });
    });
    req.on('timeout', () => req.destroy(new Error('TIMEOUT')));
    req.on('error', reject);
    req.end(data);
  });
}

/** Runs the REAL native host process exactly as Chrome does: launcher arguments + the caller origin, one framed message on stdin, one framed reply. */
export function callNativeHost(hostEntry: string, configPath: string, callerOrigin: string, message: unknown, timeoutMs = 60000): Promise<unknown> {
  return new Promise((resolveP, reject) => {
    const child = spawn(process.execPath, [hostEntry, '--config', configPath, `${callerOrigin}/`, '--parent-window=0'], { windowsHide: true, shell: false, stdio: ['pipe', 'pipe', 'ignore'] });
    let buf = Buffer.alloc(0);
    const t = setTimeout(() => { child.kill(); reject(new Error('HOST_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE(0)) { clearTimeout(t); try { resolveP(JSON.parse(buf.subarray(4, 4 + buf.readUInt32LE(0)).toString('utf8'))); } catch (e) { reject(e); } }
    });
    child.on('error', (e) => { clearTimeout(t); reject(e); });
    const body = Buffer.from(JSON.stringify(message)); const h = Buffer.alloc(4); h.writeUInt32LE(body.length, 0);
    child.stdin.end(Buffer.concat([h, body]));
  });
}

export async function selftest(root: string, deps: SetupDeps, o: { dataRoot?: string } = {}): Promise<SelfTestReport> {
  const corr = newCorrelationId();
  const stages: SelfTestReport['stages'] = [];
  const stage = async (name: string, fn: () => Promise<[StageStatus, string]> | [StageStatus, string]): Promise<boolean> => {
    const t0 = Date.now();
    let r: [StageStatus, string];
    try { r = await fn(); } catch (e) { r = ['FAIL', e instanceof SetupError ? e.code : (e as Error)?.name === 'SetupError' ? String((e as Error).message) : `ERROR ${redactText(String((e as Error)?.message ?? e)).slice(0, 120)}`]; }
    stages.push({ stage: name, status: r[0], detail: r[1], ms: Date.now() - t0 });
    deps.out(`SELFTEST ${name} ${r[0]} ${r[1]}`);
    return r[0] !== 'FAIL';
  };
  const p = installPaths(root, o.dataRoot);

  // ---- Part 1: the real installation (read-only checks) ----
  let cfg: HostConfigV1 | undefined;
  await stage('INSTALL_RECORD', () => {
    cfg = readHostConfig(p);
    if (!cfg) return ['INFO', 'NOT_INSTALLED (run install; the isolated checks below still run)'];
    const secret = deps.dpapi.unprotect(Buffer.from(cfg.protectedSecretB64, 'base64')).toString('utf8');
    return macMatches(secret, cfg) ? ['PASS', `installation=${cfg.installationId} extension=${cfg.extensionId}`] : ['FAIL', 'HOST_CONFIG_TAMPERED'];
  });
  if (cfg) {
    const c = cfg;
    await stage('HOST_MANIFEST', () => {
      const m = JSON.parse(readFileSync(p.hostManifest, 'utf8')) as { name: string; path: string; type: string; allowed_origins: string[] };
      const ok = m.name === NATIVE_HOST_NAME && m.type === 'stdio' && m.path === p.hostLauncher && m.allowed_origins.length === 1 && m.allowed_origins[0] === `${c.extensionOrigin}/`;
      const launcherOk = readFileSync(p.hostLauncher, 'utf8') === hostLauncherCmd(c.nodeExe, p.nativeHostEntry, p.hostConfig);
      return ok && launcherOk ? ['PASS', 'exactly one allowed origin; launcher pinned'] : ['FAIL', `HOST_FILES_MISMATCH manifest=${ok} launcher=${launcherOk}`];
    });
    await stage('REGISTRY', () => {
      const v = deps.registry.query(HOST_KEY);
      return v === p.hostManifest ? ['PASS', 'HKCU value points at the pinned manifest'] : v === undefined ? ['INFO', 'NOT_REGISTERED (install --register-native-host --consent)'] : ['FAIL', 'REGISTERED_ELSEWHERE'];
    });
    await stage('EXTENSION_BUILD', () => {
      const raw = readFileSync(join(p.extensionDir, 'manifest.json'), 'utf8');
      const m = JSON.parse(raw) as { key?: string; permissions?: string[] };
      const id = m.key ? extensionIdFromPublicKeyDer(Buffer.from(m.key, 'base64')) : '';
      if (!(id === c.extensionId && m.permissions?.includes('nativeMessaging'))) return ['FAIL', 'EXTENSION_ID_MISMATCH'];
      // SW-065: an installed build older than the source tree is exactly how a fix can be "accepted" without ever running. Fail loudly.
      const built = builtExtensionId(raw); const src = extensionSourceId(root);
      return built === src ? ['PASS', `id=${id} build=${built}`] : ['FAIL', `EXTENSION_STALE installed=${built ?? 'UNSTAMPED'} source=${src} (run update, then Reload in chrome://extensions)`];
    });
    await stage('DAEMON_PINNED', () => (daemonTreeDigest(root) === c.daemonTreeSha256 ? ['PASS', 'daemon files match the installation'] : ['FAIL', 'UPDATE_REQUIRES_RECONSENT (run update)']));
    await stage('INSTALLED_HOST_PING', async () => {
      const r = NativeResponseV1Schema.parse(await callNativeHost(p.nativeHostEntry, p.hostConfig, c.extensionOrigin, { v: 1, type: 'PING' }));
      return r.ok ? ['PASS', 'host answers the pinned origin'] : ['FAIL', r.code];
    });
    await stage('INSTALLED_HOST_FOREIGN_ORIGIN', async () => {
      const r = NativeResponseV1Schema.parse(await callNativeHost(p.nativeHostEntry, p.hostConfig, `chrome-extension://${'b'.repeat(32)}`, { v: 1, type: 'PING' }));
      return !r.ok && r.code === 'HOST_ORIGIN_MISMATCH' ? ['PASS', 'a different extension id is refused'] : ['FAIL', 'FOREIGN_ORIGIN_ACCEPTED'];
    });
  }

  // ---- Part 2: isolated end-to-end through the REAL native host and a REAL daemon process (benign reference operation, own private test root) ----
  const id = randomBytes(5).toString('hex');
  const stParent = join(root, '.switchyard-data', 'selftest');
  mkdirSync(stParent, { recursive: true });
  const testData = join(stParent, `run-${id}`);
  const tp = installPaths(root, testData);
  const fakeOrigin = `chrome-extension://${'m'.repeat(32)}`;
  let port = 0; let bearer = ''; let daemonPid = 0; let captureId = ''; let runId = '';
  const auth = () => ({ origin: fakeOrigin, authorization: `Bearer ${bearer}`, 'x-centcom-correlation-id': corr });
  const text = `my-centcom self-test ${corr}\nline two\ttab`;
  const expected = `${text}\n`;
  let alive = await stage('TEST_ROOT', () => { assertOrInitializePrivateDataRoot({ projectRoot: root, dataRoot: testData }); return ['PASS', 'private test data root (exact DACL)']; });
  if (alive) alive = await stage('TEST_PROVISION', async () => {
    const project = createScratchProject(join(stParent, `project-${id}`));
    const script = stageBenignScript(root, join(stParent, `benign-${id}`));
    const d = await startSecureDaemon({ projectRoot: root, dataRoot: testData, approvedProject: { projectId: 'project.selftest', root: project }, devSmokeProfiles: true, port: 0, dpapi: deps.dpapi });
    try {
      await d.provisionedActions!.provisionOperation({ pluginId: BENIGN_PLUGIN, operationId: BENIGN_OPERATION, profileId: 'reference-script-stdin', executablePath: realpathSync.native(process.execPath), codeInputPath: script });
      const inst = d.authority.createInstallation(fakeOrigin);
      d.authority.grantOperation(inst.principalId, 'project.selftest', BENIGN_PLUGIN, BENIGN_OPERATION, 'read', new Date(deps.now() + 3_600_000), true, 'RUN_CLICK');
      const now = iso(deps.now());
      writeHostFiles(tp, {
        schemaVersion: 1, hostVersion: HOST_VERSION, installationId: inst.installationId, extensionId: 'm'.repeat(32), extensionOrigin: fakeOrigin, projectRoot: root, dataRoot: testData,
        nodeExe: realpathSync.native(process.execPath), nodeSha256: sha256File(realpathSync.native(process.execPath)), daemonEntry: tp.daemonEntry, daemonTreeSha256: daemonTreeDigest(root),
        approvedProject: { projectId: 'project.selftest', root: project }, devSmokeProfiles: true, protectedSecretB64: deps.dpapi.protect(Buffer.from(inst.secret, 'utf8')).toString('base64'), createdAt: now, updatedAt: now,
      }, inst.secret);
    } finally { await d.close(); }
    return ['PASS', 'benign reference operation provisioned; test installation + RUN_CLICK grant'];
  });
  if (alive) alive = await stage('NATIVE_CONNECT_STARTS_DAEMON', async () => {
    const r = NativeResponseV1Schema.parse(await callNativeHost(tp.nativeHostEntry, tp.hostConfig, fakeOrigin, { v: 1, type: 'CONNECT' }));
    if (!r.ok || r.type !== 'CONNECTED') return ['FAIL', r.ok ? 'UNEXPECTED' : r.code];
    port = r.port; bearer = r.bearerToken; daemonPid = runtimeRecord(testData)?.pid ?? 0;
    return [r.daemonStarted ? 'PASS' : 'FAIL', `daemonStarted=${r.daemonStarted} port=${port}`];
  });
  if (alive) alive = await stage('CAPTURE_STORE', async () => {
    const r = await httpJson(port, '/v1/captures', { schemaVersion: 1, text, sha256: createHash('sha256').update(text).digest('hex'), bytes: Buffer.byteLength(text), fidelity: 'CAPTURED_RENDERED_TEXT', binding: { tabId: 1, windowId: 1, frameId: 0, documentId: 'SELFTESTDOC', nonce: 'selftest-nonce', sourceUrl: 'https://chatgpt.com/c/selftest' } }, auth());
    captureId = String(r.json.captureId ?? '');
    return r.status === 201 ? ['PASS', 'encrypted capture stored'] : ['FAIL', `HTTP ${r.status} ${JSON.stringify(r.json.error ?? {})}`];
  });
  if (alive) alive = await stage('RUN_CLICK', async () => {
    const r = await httpJson(port, `/v1/captures/${captureId}/run`, { schemaVersion: 1, projectId: 'project.selftest', pluginId: BENIGN_PLUGIN, operationId: BENIGN_OPERATION }, auth());
    runId = String(r.json.runId ?? '');
    return r.status === 202 && r.json.consent === 'RUN_CLICK' && r.json.lifecycleState === 'QUEUED' ? ['PASS', 'one click: queued without any code'] : ['FAIL', `HTTP ${r.status} state=${String(r.json.lifecycleState)} consent=${String(r.json.consent)}`];
  });
  if (alive) alive = await stage('RUN_COMPLETES', async () => {
    let since: string | null = null; const end = Date.now() + 90_000; const seen: string[] = [];
    while (Date.now() < end) {
      const r = await httpJson(port, `/v1/runs/${runId}/wait`, { schemaVersion: 1, sinceUpdatedAt: since, timeoutMs: 15000 }, auth());
      const st = String(r.json.lifecycleState); since = String(r.json.updatedAt); if (seen.at(-1) !== st) seen.push(st);
      if (['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'].includes(st)) return st === 'COMPLETED' ? ['PASS', seen.join('>')] : ['FAIL', seen.join('>')];
    }
    return ['FAIL', `TIMEOUT ${seen.join('>')}`];
  });
  if (alive) alive = await stage('RETURN_SNAPSHOT', async () => {
    const r = await httpJson(port, `/v1/runs/${runId}/return`, { schemaVersion: 1 }, auth());
    const ok = (r.status === 201 || r.status === 200) && r.json.text === expected && r.json.sha256 === createHash('sha256').update(expected).digest('hex');
    return ok ? ['PASS', `immutable snapshot ${String(r.json.bytes)} bytes, digest verified`] : ['FAIL', `HTTP ${r.status}`];
  });
  if (alive) alive = await stage('RETURN_READY_DURABLE', async () => {
    const r = await httpJson(port, '/v1/workflow/current', { schemaVersion: 1 }, auth());
    const ret = r.json.ret as { state?: string } | null;
    return ret?.state === 'RETURN_READY' ? ['PASS', 'return target recorded in the daemon (survives worker restart)'] : ['FAIL', `ret=${JSON.stringify(ret)?.slice(0, 60)}`];
  });
  if (alive) await stage('RECONNECT_NO_REPAIR', async () => {
    const r = NativeResponseV1Schema.parse(await callNativeHost(tp.nativeHostEntry, tp.hostConfig, fakeOrigin, { v: 1, type: 'CONNECT' }));
    if (!r.ok || r.type !== 'CONNECTED') return ['FAIL', r.ok ? 'UNEXPECTED' : r.code];
    const old = await httpJson(port, '/v1/workflow/current', { schemaVersion: 1 }, auth());
    bearer = r.bearerToken;
    const cur = await httpJson(port, '/v1/workflow/current', { schemaVersion: 1 }, auth());
    return !r.daemonStarted && old.status === 401 && cur.status === 200 ? ['PASS', 'silent re-session; the previous bearer is rotated out'] : ['FAIL', `started=${r.daemonStarted} old=${old.status} new=${cur.status}`];
  });
  stages.push({ stage: 'LIVE_CHATGPT_INSERT', status: 'NOT_RUN', detail: 'by design: the self-test never touches chatgpt.com or a real composer', ms: 0 });
  // cleanup (task-owned only)
  if (daemonPid) { try { process.kill(daemonPid); } catch { /* gone */ } }
  await sleep(1500);
  for (const d of [testData, join(stParent, `project-${id}`), join(stParent, `benign-${id}`)]) { try { rmSync(d, { recursive: true, force: true, maxRetries: 6, retryDelay: 300 }); } catch { /* reported below */ } }
  const ok = stages.every((s) => s.status !== 'FAIL');
  const reportPath = join(stParent, 'selftest-report.txt');
  const lines = [
    `my-centcom self-test report (redacted: no secrets, bearer, codes, prompts or personal URLs)`,
    `result=${ok ? 'PASS' : 'FAIL'} correlationId=${corr} at=${iso(deps.now())} hostVersion=${HOST_VERSION}`,
    ...stages.map((s) => `${s.stage.padEnd(30)} ${s.status.padEnd(7)} ${s.ms}ms ${redactText(s.detail)}`),
    `firstFailure=${stages.find((s) => s.status === 'FAIL')?.stage ?? 'NONE'}`,
  ];
  writeFileSync(reportPath, `${lines.join('\n')}\n`);
  return { correlationId: corr, stages, ok, reportPath };
}

// ---------------------------------------------------------------------------------------------------------------------------------------------
// confirm (attended terminal only)
// ---------------------------------------------------------------------------------------------------------------------------------------------

export async function confirm(root: string, deps: SetupDeps, ask: (q: string) => Promise<string>, dataRoot?: string): Promise<number> {
  const p = installPaths(root, dataRoot);
  const cfg = readHostConfig(p);
  if (!cfg) throw new SetupError('NOT_INSTALLED');
  const rt = runtimeRecord(p.dataRoot);
  if (!rt) throw new SetupError('DAEMON_NOT_RUNNING', 'Open the my-centcom panel once so the daemon starts, then retry.');
  const secret = deps.dpapi.unprotect(Buffer.from(cfg.protectedSecretB64, 'base64')).toString('utf8');
  const base = { schemaVersion: 1, installationId: cfg.installationId, secret };
  const pend = await httpJson(rt.port, '/v1/bootstrap/pending', base);
  const list = (pend.json.pending as Array<{ runId: string; projectId: string; pluginId: string; operationId: string; effectClass: string; promptBytes: number }>) ?? [];
  if (list.length === 0) { deps.out('NOTHING_PENDING'); return 0; }
  let n = 0;
  for (const r of list) {
    deps.out(`PENDING run=${r.runId} project=${r.projectId} operation=${r.pluginId}/${r.operationId} effect=${r.effectClass} input=${r.promptBytes} bytes`);
    if ((await ask('Allow this run to start? Type yes to confirm: ')).trim() !== 'yes') { deps.out('NOT_CONFIRMED'); continue; }
    const c = await httpJson(rt.port, '/v1/bootstrap/confirm', { ...base, runId: r.runId });
    deps.out(c.status === 200 ? `CONFIRMED ${r.runId} ${String(c.json.lifecycleState)}` : `REFUSED HTTP ${c.status}`);
    if (c.status === 200) n += 1;
  }
  return n;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------------------------------------

function parseOps(argv: string[]): Array<{ pluginId: string; operationId: string }> {
  const out: Array<{ pluginId: string; operationId: string }> = [];
  for (let i = 0; i < argv.length; i += 1) if (argv[i] === '--operation') {
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})$/.exec(argv[i + 1] ?? '');
    if (!m) throw new SetupError('BAD_ARGUMENT', '--operation <plugin-id>/<operation-id>');
    out.push({ pluginId: m[1], operationId: m[2] });
  }
  return out;
}
const val = (argv: string[], n: string): string | undefined => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };

export async function cli(argv: string[], deps: SetupDeps = productionSetupDeps()): Promise<number> {
  const root = projectRootFromHere();
  const cmd = argv[0] && !argv[0].startsWith('--') ? argv[0] : 'plan';
  const flags = new Set(argv.filter((a) => a.startsWith('--')));
  try {
    switch (cmd) {
      case 'plan': {
        const p = installPaths(root);
        for (const l of [
          'PLAN (nothing is changed by this command):',
          `  1. build the installed extension with a pinned key into ${p.extensionDir}`,
          `  2. create a revocable installation record and protect its secret with Windows DPAPI (CurrentUser) in ${p.installDir}`,
          `  3. write the native host manifest (exactly one allowed extension origin) and its launcher into ${p.nativeHostDir}`,
          '  4. register the approved project and RUN_CLICK read-only grants for the operations you name',
          `  5. ONLY with --register-native-host --consent: reg add "${HOST_KEY}" /ve /t REG_SZ /d "${p.hostManifest}" /f`,
          'Example: npm run centcom -- install --create-scratch-project --dev-smoke-benign --register-native-host --consent',
        ]) deps.out(l);
        return 0;
      }
      case 'install': case 'update': {
        const r = await install(root, {
          ...(val(argv, '--approved-project-root') ? { approvedProjectRoot: val(argv, '--approved-project-root') } : {}), ...(val(argv, '--project-id') ? { projectId: val(argv, '--project-id') } : {}),
          createScratchProject: flags.has('--create-scratch-project'), operations: parseOps(argv), devSmokeBenign: flags.has('--dev-smoke-benign'),
          ...(val(argv, '--grant-days') ? { grantDays: Math.min(365, Math.max(1, Number(val(argv, '--grant-days')))) } : {}),
          registerNativeHost: flags.has('--register-native-host'), consent: flags.has('--consent'),
        }, deps, cmd);
        deps.out(`DONE ${cmd}: load the extension once from ${r.extensionDir} (chrome://extensions -> Developer mode -> Load unpacked); its id must be ${r.extensionId}.`);
        return 0;
      }
      case 'register-cli': {
        const packageRoot=val(argv,'--package-root'), projectId=val(argv,'--project'), ownerPrincipalId=val(argv,'--principal');
        if(!packageRoot||!projectId||!ownerPrincipalId)throw new SetupError('REGISTRATION_INPUT_REQUIRED');
        const ledger=new SqliteLedger(join(installPaths(root).dataRoot,SECURE_DB_FILE_NAME));
        try{if(!ledger.principalIsEnabled(ownerPrincipalId)||!ledger.getProjectRoot(projectId))throw new SetupError('REGISTRATION_SCOPE_INVALID');
          const service=new InstalledCliRegistrations(ledger);await service.recover();
          await service.discover({packageRoot:resolve(packageRoot),executablePath:process.execPath,projectId,ownerPrincipalId});
          deps.out('REGISTERED my-dev-kit; disabled, unqualified; review in Connected Tools');return 0;
        }finally{ledger.close();}
      }
      case 'status': for (const [k, v] of Object.entries(status(root, deps))) deps.out(`${k}=${v}`); return 0;
      case 'diagnose': {
        // SW-068: the ONE predictable place for a failed execution's evidence. `npm run centcom -- diagnose [<run-id>|<corr.id>|latest]` prints the category and correlation id and
        // writes the redacted, shareable export to .switchyard-data/diagnostics/<correlation-id>.json. Nothing raw is stored anywhere, so nothing raw can be exported.
        const key = argv[1] && !argv[1].startsWith('--') ? argv[1] : 'latest';
        // --data-root <dir> reads another data root (a copy, a test ledger). The ledger is NEVER migrated by this command: opening a ledger would apply pending schema changes, and an
        // installed daemon that has not been updated would then refuse its own database. An older ledger is reported and left untouched (run `update` first).
        const dataRootArg = val(argv, '--data-root');
        const dbFile = join(dataRootArg ? resolve(dataRootArg) : installPaths(root).dataRoot, SECURE_DB_FILE_NAME);
        if (!existsSync(dbFile)) { deps.out('DIAGNOSE_NO_LEDGER'); return 1; }
        const peek = new DatabaseSync(dbFile, { readOnly: true });
        let version = 0;
        try { version = Number((peek.prepare('PRAGMA user_version').get() as { user_version: number }).user_version); } finally { peek.close(); }
        if (version !== LEDGER_SCHEMA_VERSION) { deps.out(`DIAGNOSE_LEDGER_VERSION ${version} (this build reads ${LEDGER_SCHEMA_VERSION}); nothing was changed. Run: npm run centcom -- update`); return 1; }
        const ledger = new SqliteLedger(dbFile);
        try {
          const tel = new ExecutionTelemetry(ledger);
          const runId = key === 'latest' ? ledger.findExecutionEvidenceRun() : key.startsWith('corr.') ? ledger.findExecutionEvidenceRun(key) : key;
          if (!runId || !ledger.getExecutionEvidence(runId)) { deps.out('DIAGNOSE_NO_EVIDENCE'); return 1; }
          const ev = ledger.getRunEvidence(runId).lifecycle;
          const state = ev.length > 0 ? ev[ev.length - 1].state : 'UNKNOWN';
          const exp = tel.exportEvidence({ runId }, state);
          if (!exp) { deps.out('DIAGNOSE_NO_EVIDENCE'); return 1; }
          const dir = join(root, '.switchyard-data', 'diagnostics');
          mkdirSync(dir, { recursive: true });
          const file = join(dir, `${exp.correlationId}.json`);
          writeFileSync(file, JSON.stringify(exp, null, 2));
          const c = exp.classification;
          deps.out(`DIAGNOSE correlationId=${exp.correlationId} run=${exp.runId} state=${state} category=${c?.category ?? 'NONE'} basis=${c?.basis ?? '-'} causeDetermined=${c?.causeDetermined ?? false} lastStage=${exp.lastStage} events=${exp.events.length}`);
          deps.out(`EXPORT ${file}`);
          return 0;
        } finally { ledger.close(); }
      }
      case 'stage-ca': {
        // SW-069: writes the REVIEWED Mozilla root bundle of the RUNNING Node to an immutable, digest-pinned file the restricted identity can read but never modify. It refuses (writes
        // nothing) unless this Node is exactly the reviewed release and its bundle is exactly the reviewed digest: a Node update needs a reviewed new entry, never a silent regeneration.
        try {
          const r = stageCaBundle({ stagingRoot: join(root, '.switchyard-data', 'agents'), id: 'mozilla-node-v24.20.0-win-x64' });
          deps.out(`STAGED_CA ${r.reused ? 'REUSED_VERIFIED' : 'NEW'} certs=${r.certCount} file=${r.path}`);
          return 0;
        } catch (e) { deps.out(`STAGE_CA_FAILED ${e instanceof CaBundleError ? e.message : 'UNEXPECTED'}`); return 1; }
      }
      case 'stage-codex': {
        // SW-067: copy the REVIEWED Codex build (every file digest-checked) to an immutable project-local directory the restricted identity can execute. Nothing is run.
        const appData = process.env.APPDATA;
        const source = val(argv, '--source') ?? (appData ? join(appData, 'npm', 'node_modules', '@openai', 'codex', 'node_modules', '@openai', 'codex-win32-x64', 'vendor', 'x86_64-pc-windows-msvc') : '');
        try {
          const r = stageAgentBuild({ sourceDir: source, stagingRoot: join(root, '.switchyard-data', 'agents'), buildId: 'codex-0.167.0-win32-x64' });
          deps.out(`STAGED ${r.reused ? 'REUSED_VERIFIED' : 'NEW'} entrypoint=${r.entrypoint}`);
          return 0;
        } catch (e) { deps.out(`STAGE_FAILED ${e instanceof StagingError ? e.message : 'UNEXPECTED'}`); return 1; }
      }
      case 'stop': stop(root, deps); return 0;
      case 'uninstall': await uninstall(root, { consent: flags.has('--consent') }, deps); return 0;
      case 'selftest': { const r = await selftest(root, deps); deps.out(`SELFTEST ${r.ok ? 'PASS' : 'FAIL'} correlationId=${r.correlationId} report=${r.reportPath}`); return r.ok ? 0 : 1; }
      case 'confirm': {
        if (!process.stdin.isTTY || !process.stdout.isTTY) throw new SetupError('TTY_REQUIRED', 'Run it in an interactive terminal.');
        const rl = (await import('node:readline/promises')).createInterface({ input: process.stdin, output: process.stdout });
        try { await confirm(root, deps, (q) => rl.question(q)); } finally { rl.close(); }
        return 0;
      }
      default: throw new SetupError('UNKNOWN_COMMAND', 'Commands: plan | install | update | status | selftest | confirm | stop | uninstall');
    }
  } catch (e) {
    const code = e instanceof SetupError ? e.code : 'SETUP_FAILED';
    deps.out(`ERROR ${code}${e instanceof SetupError && e.action ? ` -> ${e.action}` : ''}`);
    if (!(e instanceof SetupError)) deps.out(`DETAIL ${redactText(String((e as Error)?.message ?? e))}`);
    return 1;
  }
}

const isDirect = (() => { try { return realpathSync(fileURLToPath(import.meta.url)).toLowerCase() === realpathSync(process.argv[1] ?? '').toLowerCase(); } catch { return false; } })();
if (isDirect) cli(process.argv.slice(2)).then((code) => process.exit(code), () => process.exit(1));
