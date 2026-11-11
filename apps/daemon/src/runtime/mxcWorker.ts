// Trusted fixed-profile broker, launched ONLY by C06's existing pinned Windows
// Job supervisor. Its child is untrusted; its stdout cannot write broker frames.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { canonical, hash, inside, verifyMxcRuntime, MXC_PINS } from './mxcIntegrity.js';
import { TEST_PROFILES } from './testProfiles.js';
import type { ContainerRequest } from '../../../../.switchyard-dev/tools/sw087/sdk/package/dist/v1/index.js';

const emit = (kind: string, value: unknown): void => { process.stdout.write(JSON.stringify({ kind, value }) + '\n'); };
async function main(): Promise<void> {
  const input = readFileSync(0, 'utf8'); if (Buffer.byteLength(input) > 16000) throw new Error('MXC_REQUEST_INVALID');
  const i = JSON.parse(input) as Record<string, string>;
  const keys = ['projectRoot', 'workspaceRoot', 'tempDir', 'workspaceBoundary', 'tempBoundary', 'profileId'];
  if (Object.keys(i).length !== keys.length || keys.some(k => typeof i[k] !== 'string')) throw new Error('MXC_REQUEST_INVALID');
  const profile = TEST_PROFILES[i.profileId]; if (!profile) throw new Error('PROFILE_UNKNOWN');
  if (!inside(i.workspaceBoundary, i.workspaceRoot) || !inside(i.tempBoundary, i.tempDir)) throw new Error('MXC_PATH_UNREVIEWED');
  const runtime = verifyMxcRuntime(i.projectRoot);
  if (process.execPath.toLowerCase() !== runtime.node.toLowerCase() || process.versions.node !== MXC_PINS.node) throw new Error('MXC_RUNTIME_INTEGRITY');
  const sdk = await import(pathToFileURL(runtime.sdk).href) as typeof import('../../../../.switchyard-dev/tools/sw087/sdk/package/dist/v1/index.js');
  const request: ContainerRequest = {
    command: `"${runtime.node}" ${profile.args.join(' ')}`, containment: { type: 'processcontainer', config: { capabilities: [] } },
    filesystem: { readonlyPaths: [runtime.node, canonical(i.workspaceRoot)], readwritePaths: [canonical(i.tempDir)], deniedPaths: [join(i.workspaceRoot, '.git')], clearPolicyOnExit: true },
    network: { egress: { default: 'deny' }, ingress: { default: 'deny', hostLoopback: 'deny' } },
    ui: { disable: false, clipboard: 'none', allowInputInjection: false }, workingDirectory: i.workspaceRoot, timeoutMs: profile.timeoutMs,
    environment: { SystemRoot: process.env.SystemRoot, LOCALAPPDATA: i.tempDir, TEMP: i.tempDir, TMP: i.tempDir, CENTCOM_TEST_OUTPUT: i.tempDir }, inheritDefaultEnvironment: false,
  };
  const probe = sdk.probe(request);
  if (probe.error || probe.tier !== 'base-container' || probe.needsDaclAugmentation || probe.warnings.length) throw new Error('MXC_POLICY_UNSUPPORTED');
  emit('attestation', { mode: 'OFFLINE_SYNTHETIC_ONLY', tier: probe.tier, runtime: runtime.fingerprint, policy: hash(JSON.stringify(request)), profile: profile.id, network: 'DENY_INGRESS_EGRESS_LOOPBACK' });
  const child = await sdk.spawn(request, { telemetry: { enabled: false } });
  emit('started', { pid: child.id });
  for (const [name, stream] of [['stdout', child.standardOutput], ['stderr', child.standardError]] as const) stream?.on('data', (b: Buffer) => emit(name, b.toString('base64')));
  const wait = await child.wait();
  emit('exit', wait);
}
void main().catch((e: unknown) => { emit('error', { code: e instanceof Error && /^[A-Z_]{3,64}$/.test(e.message) ? e.message : 'MXC_STARTUP_FAILED' }); process.exitCode = 70; });
