import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { StringDecoder } from 'node:string_decoder';
import { createBoundedProcessHost, type ProcessObserver } from './boundedProcessHost.js';
import type { WindowsJobSupervisor } from './windows/windowsJobSupervisor.js';
import { canonical, hash, inside, verifyMxcRuntime, MXC_PINS } from './mxcIntegrity.js';
import { judgeTestRun, parseTapSummary, TEST_PROFILES, type TestExecutor } from './testExecution.js';

/** C06 adapter; production readiness is deliberately absent. A caller cannot
 * choose an executable/argv/network rule. The existing host/supervisor owns the
 * broker tree; MXC owns the inner PSEC. No restricted-token fallback. */
export function createMxcTestExecutor(cfg: { projectRoot: string; supervisor: WindowsJobSupervisor; syntheticWorkspaceBoundary?: string; tempBoundary: string }): TestExecutor {
  const broker = join(dirname(fileURLToPath(import.meta.url)), 'mxcWorker.js');
  const closure = ['mxcWorker.js', 'mxcIntegrity.js', 'testProfiles.js'].map(n => ({ path: join(dirname(broker), n), sha: hash(readFileSync(join(dirname(broker), n))) }));
  const hosts = new Map<string, ReturnType<typeof createBoundedProcessHost>>();
  const seen = new Set<string>();
  let closed = false;
  // CALLER_TOKEN applies to this trusted broker, NEVER to project code.
  if (cfg.supervisor.executionIdentity !== 'CALLER_TOKEN') throw new Error('MXC_SUPERVISOR_INVALID');
  const checkSource = (dir: string): void => { let files = 0, bytes = 0;
   const walk = (current: string, depth: number): void => { if (depth > 32) throw new Error('MXC_SOURCE_LIMIT'); for (const n of readdirSync(current)) {
    if (n === '.git') continue;
    if (++files > 4096) throw new Error('MXC_SOURCE_LIMIT');
    const p = join(current, n), s = lstatSync(p);
    if (s.isSymbolicLink() || (!s.isDirectory() && s.nlink !== 1)) throw new Error('MXC_PATH_UNREVIEWED');
    if (s.isDirectory()) walk(p, depth + 1); else if ((bytes += s.size) > 128 * 1024 * 1024) throw new Error('MXC_SOURCE_LIMIT');
   } }; walk(dir, 0); };
  return {
    executionIdentity: 'MXC_PROCESS_CONTAINER_SYNTHETIC',
    executableSha256: async () => MXC_PINS.nodeSha256,
    async run(i) {
      if (!cfg.syntheticWorkspaceBoundary) return { refused: 'TEST_BOUNDARY_UNVERIFIED' };
      if (closed) return { refused: 'HOST_CLOSED' };
      if (!i.observer) return { refused: 'TELEMETRY_UNAVAILABLE' };
      if (Object.keys(i).some(k => !['runId','profileId','workspaceRoot','tempDir','expectedMinTests','observer'].includes(k))) return { refused: 'MXC_REQUEST_INVALID' };
      if (!Number.isSafeInteger(i.expectedMinTests) || i.expectedMinTests < 1) return { refused: 'MXC_REQUEST_INVALID' };
      const profile = TEST_PROFILES[i.profileId]; if (!profile) return { refused: 'PROFILE_UNKNOWN' };
      if (seen.has(i.runId)) return { refused: 'DUPLICATE_RUN_ID' }; seen.add(i.runId);
      try {
        if (!inside(cfg.syntheticWorkspaceBoundary, i.workspaceRoot) || !inside(cfg.tempBoundary, i.tempDir)) throw new Error('MXC_PATH_UNREVIEWED');
        checkSource(i.workspaceRoot);
        const runtime = verifyMxcRuntime(cfg.projectRoot);
        for (const f of closure) if (hash(readFileSync(canonical(f.path))) !== f.sha) throw new Error('MXC_BROKER_INTEGRITY');
        let buffer = '', stdout = '', stderr = '', attested = false, started = false, terminal: { exitCode: number; timedOut: boolean } | undefined, error = '', protocol = false;
        let outputLimited = false;
        const byteCounts = { stdout: 0, stderr: 0 };
        const decoders = { stdout: new StringDecoder('utf8'), stderr: new StringDecoder('utf8') };
        const observer: ProcessObserver = {
          lifecycle: (s, d) => i.observer!.lifecycle(s, d),
          chunk: (stream, bytes) => {
            if (stream === 'stderr') { stderr += Buffer.from(bytes).toString('utf8'); i.observer!.chunk(stream, bytes); return; }
            buffer += Buffer.from(bytes).toString('utf8');
            let nl: number; while ((nl = buffer.indexOf('\n')) >= 0) {
              const line = buffer.slice(0, nl); buffer = buffer.slice(nl + 1);
              try {
                const f = JSON.parse(line) as { kind: string; value: any };
                if (terminal || error) throw new Error('order');
                if (f.kind === 'attestation' && !attested && f.value.tier === 'base-container' && f.value.runtime === runtime.fingerprint && f.value.profile === profile.id && f.value.mode === 'OFFLINE_SYNTHETIC_ONLY') { attested = true; i.observer!.lifecycle('MXC_POLICY_ATTESTED', { tier: f.value.tier, policy: f.value.policy, synthetic: true }); }
                else if (f.kind === 'started' && attested && !started && Number.isInteger(f.value.pid)) { started = true; i.observer!.lifecycle('MXC_CHILD_STARTED', { pid: f.value.pid }); }
                else if ((f.kind === 'stdout' || f.kind === 'stderr') && started && typeof f.value === 'string') {
                  const b = Buffer.from(f.value, 'base64'); byteCounts[f.kind] += b.length;
                  if (byteCounts[f.kind] > (f.kind === 'stdout' ? 1_048_576 : 262144)) { outputLimited = true; i.observer!.lifecycle('FAILED_MXC_OUTPUT_LIMIT', { stream: f.kind }); void hosts.get(i.runId)?.cancel(i.runId); continue; }
                  if (f.kind === 'stdout') stdout += decoders.stdout.write(b); else stderr += decoders.stderr.write(b); i.observer!.chunk(f.kind, b);
                }
                else if (f.kind === 'exit' && started && Number.isInteger(f.value.exitCode) && typeof f.value.timedOut === 'boolean') { stdout += decoders.stdout.end(); stderr += decoders.stderr.end(); terminal = f.value; }
                else if (f.kind === 'error' && typeof f.value.code === 'string') error = f.value.code;
                else throw new Error('frame');
              } catch { protocol = true; }
            }
          },
        };
        // The privileged broker never starts in project-controlled storage
        // (including Windows DLL-search cwd). Only the inner PSEC child uses it.
        const brokerRoot = canonical(cfg.projectRoot); // trusted application checkout, with the host's required Git root marker
        const host = createBoundedProcessHost({ approvedProjectRoot: brokerRoot, approvedExecutablePath: runtime.node, approvedExecutableSha256: MXC_PINS.nodeSha256, supervisor: cfg.supervisor, stdin: { maxBytes: 16000 }, observer,
          limits: { timeoutMs: profile.timeoutMs, maxStdoutBytes: 1_048_576, maxStderrBytes: 262144, maxArguments: 8, maxArgvBytes: 4096 } });
        hosts.set(i.runId, host);
        const result = await host.run({ runId: i.runId, executablePath: runtime.node, args: [broker], cwd: brokerRoot, environment: { SystemRoot: process.env.SystemRoot!, TEMP: i.tempDir, TMP: i.tempDir },
          stdinUtf8: JSON.stringify({ projectRoot: canonical(cfg.projectRoot), workspaceRoot: canonical(i.workspaceRoot), tempDir: canonical(i.tempDir), workspaceBoundary: canonical(cfg.syntheticWorkspaceBoundary), tempBoundary: canonical(cfg.tempBoundary), profileId: profile.id }) });
        if (error) return { refused: error };
        const outcome = outputLimited ? 'OUTPUT_LIMIT_EXCEEDED' : result.outcome === 'EXITED' && terminal?.timedOut ? 'TIMEOUT' : result.outcome;
        const summary = parseTapSummary(stdout), judged = judgeTestRun({ outcome, exitCode: terminal?.exitCode ?? result.exitCode, summary, expectedMinTests: i.expectedMinTests });
        const reasons = [...judged.reasons];
        if (!attested || !started || !terminal || protocol || buffer.length || result.exitCode !== 0) reasons.push('MXC_PROTOCOL_INCOMPLETE');
        if (result.processTreeTerminated !== true) reasons.push('TREE_UNCONFIRMED');
        return { passed: reasons.length === 0, reasons, outcome, exitCode: terminal?.exitCode ?? result.exitCode, summary, stdoutSha256: hash(stdout), durationMs: result.durationMs, profileId: profile.id, identity: attested ? 'MXC_PROCESS_CONTAINER_SYNTHETIC' : null, treeTerminated: result.processTreeTerminated };
      } catch (e) { return { refused: e instanceof Error ? (('code' in e ? e.code : e.message) as string) : 'MXC_LAUNCH_REFUSED' }; }
      finally { const host = hosts.get(i.runId); if (host) { await host.close(); hosts.delete(i.runId); } }
    },
    cancel: async runId => await hosts.get(runId)?.cancel(runId) ?? false,
    async close() { closed = true; await Promise.all([...hosts.values()].map(h => h.close())); hosts.clear(); },
  };
}
