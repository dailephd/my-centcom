import { createHash } from 'node:crypto';
import { createReadStream, lstatSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, join } from 'node:path';
import { createBoundedProcessHost, type ProcessObserver } from './boundedProcessHost.js';
import type { WindowsJobSupervisor } from './windows/windowsJobSupervisor.js';

/**
 * C06 CONTROLLED TEST EXECUTION (SW-080). A model, a proposal or a project file can REQUEST a reviewed test profile by id; none of them can create executable authority.
 *
 *   - Profiles are CODE (this file). A profile fixes the executable name, the complete argument template and the timeout. There is no argument, flag, script path, working-directory
 *     or environment value that any caller can supply. Adding a profile is a code review.
 *   - The executable is the trusted composition's pinned interpreter; its SHA-256 is verified by the bounded process host before every launch (tampering => EXECUTABLE_DIGEST_MISMATCH).
 *   - The process is created by the restricted-identity supervisor (Low integrity, restricted token, Job-supervised tree). The workspace is granted READ-only to that identity by the
 *     trusted caller; only the task-owned TEMP directory is writable. Working-directory choice is NOT presented as confinement: the grant is.
 *   - A test process EXITING 0 is not a pass. The pass verdict is derived from the runner's own TAP summary: tests >= the independently required minimum, pass == tests, and
 *     zero fail / cancelled / skipped / todo. Every dimension is returned so that a caller can see exactly why a run did not pass.
 */

export interface TestProfile { readonly id: string; readonly description: string; readonly executableName: string; readonly args: readonly string[]; readonly timeoutMs: number }
/** The ONLY profiles. `node --test` discovers `*.test.js` and `test/` files itself; the preserve-symlinks flags are the reviewed ones the restricted identity needs (it cannot lstat parents of the project). */
export const TEST_PROFILES: Readonly<Record<string, TestProfile>> = Object.freeze({
  'node-test-v1': Object.freeze({ id: 'node-test-v1', description: 'Node.js built-in test runner over the workspace, TAP summary', executableName: 'node.exe', args: Object.freeze(['--preserve-symlinks', '--preserve-symlinks-main', '--test', '--test-reporter=tap']), timeoutMs: 60_000 }),
});

export interface TestSummary { tests: number; pass: number; fail: number; cancelled: number; skipped: number; todo: number }
export interface TestRunResult {
  readonly passed: boolean;
  readonly reasons: readonly string[];
  readonly outcome: string;
  readonly exitCode: number | null;
  readonly summary: TestSummary | null;
  readonly stdoutSha256: string;
  readonly durationMs: number;
  readonly profileId: string;
  readonly identity: string | null;
  readonly treeTerminated: boolean | null;
}

/** Parses the TAP summary lines Node prints at the end of a run. null = no summary at all (a run that never reported cannot be a pass). */
export function parseTapSummary(stdout: string): TestSummary | null {
  const pick = (k: string): number | undefined => { const m = new RegExp('^# ' + k + ' (\\d+)\\s*$', 'm').exec(stdout); return m ? Number(m[1]) : undefined; };
  const tests = pick('tests'); const pass = pick('pass'); const fail = pick('fail');
  if (tests === undefined || pass === undefined || fail === undefined) return null;
  return { tests, pass, fail, cancelled: pick('cancelled') ?? 0, skipped: pick('skipped') ?? 0, todo: pick('todo') ?? 0 };
}

/** Decides pass/fail from the process facts AND the runner's own summary. Pure; exported so the rule itself can be attacked in tests. */
export function judgeTestRun(i: { outcome: string; exitCode: number | null; summary: TestSummary | null; expectedMinTests: number }): { passed: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (i.outcome !== 'EXITED') reasons.push('PROCESS_' + i.outcome);
  if (i.exitCode !== 0) reasons.push('EXIT_CODE_NONZERO');
  const s = i.summary;
  if (!s) reasons.push('NO_TEST_SUMMARY');
  else {
    if (s.tests < Math.max(1, i.expectedMinTests)) reasons.push('TOO_FEW_TESTS');
    if (s.fail !== 0) reasons.push('ASSERTIONS_FAILED');
    if (s.cancelled !== 0) reasons.push('TESTS_CANCELLED');
    if (s.skipped !== 0) reasons.push('TESTS_SKIPPED');
    if (s.todo !== 0) reasons.push('TESTS_TODO');
    if (s.pass !== s.tests) reasons.push('NOT_ALL_PASSED');
  }
  return { passed: reasons.length === 0, reasons };
}

const sha = (b: string): string => createHash('sha256').update(b).digest('hex');
async function fileSha(p: string): Promise<string> { const h = createHash('sha256'); await new Promise<void>((res, rej) => { createReadStream(p).on('data', (d) => h.update(d)).on('end', () => res()).on('error', rej); }); return h.digest('hex'); }

export interface TestExecutor {
  run(i: { runId: string; profileId: string; workspaceRoot: string; tempDir: string; expectedMinTests: number; observer?: ProcessObserver }): Promise<TestRunResult | { readonly refused: string }>;
  close(): Promise<void>;
}

export function createTestExecutor(cfg: { nodeExecutablePath: string; supervisor: WindowsJobSupervisor }): TestExecutor {
  if (!isAbsolute(cfg.nodeExecutablePath)) throw new Error('TEST_EXECUTOR_CONFIG_INVALID');
  const exe = realpathSync.native(cfg.nodeExecutablePath);
  if (!lstatSync(exe).isFile()) throw new Error('TEST_EXECUTOR_CONFIG_INVALID');
  const pinned = fileSha(exe); // the trusted digest of the pinned interpreter, taken once at composition
  const hosts: Array<{ close(): Promise<void> }> = [];
  return Object.freeze({
    async run(i: Parameters<TestExecutor["run"]>[0]) {
      const profile = TEST_PROFILES[i.profileId]; // an unknown id has no meaning; nothing is derived from it
      if (!profile) return { refused: 'PROFILE_UNKNOWN' };
      if (basename(exe).toLowerCase() !== profile.executableName) return { refused: 'EXECUTABLE_NOT_THE_PROFILES' };
      const digest = await pinned;
      const host = createBoundedProcessHost({
        approvedProjectRoot: i.workspaceRoot, approvedExecutablePath: exe, approvedExecutableSha256: digest, supervisor: cfg.supervisor,
        limits: { timeoutMs: profile.timeoutMs, maxStdoutBytes: 1_048_576, maxStderrBytes: 262_144, maxArgvBytes: 4096, maxArguments: 16 },
        ...(i.observer ? { observer: i.observer } : {}),
      });
      hosts.push(host);
      const env: Record<string, string> = { SystemRoot: process.env.SystemRoot ?? 'C:\\Windows', TEMP: i.tempDir, TMP: i.tempDir };
      try {
        const r = await host.run({ runId: i.runId, executablePath: exe, args: [...profile.args], cwd: i.workspaceRoot, environment: env });
        const summary = parseTapSummary(r.stdoutUtf8);
        const j = judgeTestRun({ outcome: r.outcome, exitCode: r.exitCode, summary, expectedMinTests: i.expectedMinTests });
        return { passed: j.passed, reasons: j.reasons, outcome: r.outcome, exitCode: r.exitCode, summary, stdoutSha256: sha(r.stdoutUtf8), durationMs: r.durationMs, profileId: profile.id,
          identity: r.supervision?.executionIdentity ?? null, treeTerminated: r.processTreeTerminated };
      } catch (e) {
        return { refused: String((e as { code?: string }).code ?? 'TEST_LAUNCH_REFUSED') };
      } finally { try { await host.close(); } catch { /* closed */ } }
    },
    async close() { for (const h of hosts.splice(0)) { try { await h.close(); } catch { /* closed */ } } },
  });
}
void join;
