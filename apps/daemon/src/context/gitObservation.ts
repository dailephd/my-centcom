import { execFile } from 'node:child_process';
import { lstatSync, realpathSync } from 'node:fs';
import { isAbsolute, normalize, sep } from 'node:path';
import { GitWorkingTreeStateV1Schema, type GitWorkingTreeStateV1 } from '@my-centcom/contracts';

/**
 * C07 minimum Git observation (SW-051): branch, HEAD and dirty/untracked state of one approved worktree at an explicit time.
 *
 * Read-only and bounded: the pinned git executable comes only from trusted composition (never PATH), runs with shell:false,
 * windowsHide, a timeout, an output cap and a brand-new environment (no user or global Git configuration, no terminal prompt,
 * GIT_OPTIONAL_LOCKS=0 so status does not rewrite the index). core.fsmonitor is forced off so a repository-configured monitor
 * program cannot be started by an observation. The observed root must be exactly the worktree top level (a directory nested inside
 * some other repository is refused). An observation is a fact at observedAt; an unchanged HEAD never means "no edits".
 * This module decides nothing about runs, artifacts or validation.
 */

export type GitObservationCode = 'ROOT_INVALID' | 'GIT_UNAVAILABLE' | 'GIT_FAILED' | 'GIT_NO_COMMITS' | 'SCAN_LIMIT' | 'OUTPUT_INVALID';

export type GitObservationResult =
  | { readonly ok: true; readonly state: GitWorkingTreeStateV1 }
  | { readonly ok: false; readonly code: GitObservationCode };

export interface GitObserver {
  observe(projectId: string, canonicalRoot: string): Promise<GitObservationResult>;
}

const WIN = process.platform === 'win32';
const sameFs = (a: string, b: string): boolean => (WIN ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => (p.length > 3 ? p.replace(/[\\/]+$/, '') : p);
const unify = (p: string): string => trimSep(normalize(p.replace(/\//g, sep)));
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

export function createGitObserver(config: {
  gitExecutablePath: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  maxFiles?: number;
  now?: () => number;
}): GitObserver {
  if (config === null || typeof config !== 'object') throw new Error('GIT_OBSERVER_CONFIG_INVALID');
  const git = config.gitExecutablePath;
  if (typeof git !== 'string' || !isAbsolute(git) || CONTROL.test(git) || git.split(/[\\/]+/).includes('..')) throw new Error('GIT_OBSERVER_CONFIG_INVALID');
  try {
    const st = lstatSync(git);
    if (!st.isFile() || st.isSymbolicLink() || !sameFs(trimSep(realpathSync.native(git)), unify(git))) throw new Error('alias');
  } catch {
    throw new Error('GIT_OBSERVER_CONFIG_INVALID');
  }
  const timeoutMs = config.timeoutMs ?? 10_000;
  const maxOutputBytes = config.maxOutputBytes ?? 1_048_576;
  const maxFiles = config.maxFiles ?? 5_000;
  const now = config.now ?? Date.now;
  const env: Record<string, string> = {
    GIT_OPTIONAL_LOCKS: '0',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: WIN ? 'NUL' : '/dev/null',
  };
  if (WIN && typeof process.env.SystemRoot === 'string') env.SystemRoot = process.env.SystemRoot;

  const run = (root: string, args: readonly string[]): Promise<{ code: number | 'SPAWN' | 'LIMIT'; out: string }> =>
    new Promise((resolve) => {
      execFile(git, ['-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-C', root, ...args],
        { env, shell: false, windowsHide: true, timeout: timeoutMs, maxBuffer: maxOutputBytes, encoding: 'utf8' },
        (err, stdout) => {
          if (!err) return resolve({ code: 0, out: stdout });
          const e = err as NodeJS.ErrnoException & { code?: unknown };
          if (e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') return resolve({ code: 'LIMIT', out: '' });
          if (typeof e.code === 'number') return resolve({ code: e.code, out: stdout ?? '' });
          return resolve({ code: 'SPAWN', out: '' });
        });
    });

  async function observe(projectId: string, canonicalRoot: string): Promise<GitObservationResult> {
    if (typeof projectId !== 'string' || projectId.length === 0 || typeof canonicalRoot !== 'string' || !isAbsolute(canonicalRoot) || CONTROL.test(canonicalRoot)) {
      return { ok: false, code: 'ROOT_INVALID' };
    }
    let root: string;
    try {
      const st = lstatSync(canonicalRoot);
      if (!st.isDirectory() || st.isSymbolicLink()) return { ok: false, code: 'ROOT_INVALID' };
      root = trimSep(realpathSync.native(canonicalRoot));
      if (!sameFs(root, unify(canonicalRoot))) return { ok: false, code: 'ROOT_INVALID' }; // alias, junction or short name
    } catch {
      return { ok: false, code: 'ROOT_INVALID' };
    }
    const top = await run(root, ['rev-parse', '--show-toplevel']);
    if (top.code === 'SPAWN') return { ok: false, code: 'GIT_UNAVAILABLE' };
    if (top.code !== 0) return { ok: false, code: 'GIT_FAILED' };
    if (!sameFs(unify(top.out.trim()), root)) return { ok: false, code: 'ROOT_INVALID' }; // not the worktree top level
    const head = await run(root, ['rev-parse', '--verify', '--quiet', 'HEAD']);
    if (head.code !== 0) return { ok: false, code: head.code === 'SPAWN' ? 'GIT_UNAVAILABLE' : 'GIT_NO_COMMITS' };
    const branch = await run(root, ['rev-parse', '--abbrev-ref', 'HEAD']);
    if (branch.code !== 0) return { ok: false, code: 'GIT_FAILED' };
    const status = await run(root, ['status', '--porcelain=v1', '-z', '--untracked-files=all', '--no-renames']);
    if (status.code === 'LIMIT') return { ok: false, code: 'SCAN_LIMIT' };
    if (status.code !== 0) return { ok: false, code: 'GIT_FAILED' };
    const dirtyFiles: string[] = [];
    const untrackedFiles: string[] = [];
    for (const entry of status.out.split('\0')) {
      if (entry.length === 0) continue;
      if (entry.length < 4 || entry[2] !== ' ') return { ok: false, code: 'OUTPUT_INVALID' };
      const xy = entry.slice(0, 2);
      const path = entry.slice(3);
      if (path.length === 0 || CONTROL.test(path)) return { ok: false, code: 'OUTPUT_INVALID' };
      (xy === '??' ? untrackedFiles : dirtyFiles).push(path);
      if (dirtyFiles.length + untrackedFiles.length > maxFiles) return { ok: false, code: 'SCAN_LIMIT' };
    }
    const parsed = GitWorkingTreeStateV1Schema.safeParse({
      schemaVersion: 1,
      projectId,
      branch: branch.out.trim(),
      headCommit: head.out.trim(),
      clean: dirtyFiles.length === 0 && untrackedFiles.length === 0,
      dirtyFiles,
      untrackedFiles,
      observedAt: new Date(now()).toISOString(),
    });
    if (!parsed.success) return { ok: false, code: 'OUTPUT_INVALID' };
    return { ok: true, state: Object.freeze({ ...parsed.data, dirtyFiles: Object.freeze([...parsed.data.dirtyFiles]), untrackedFiles: Object.freeze([...parsed.data.untrackedFiles]) }) as GitWorkingTreeStateV1 };
  }

  return Object.freeze({ observe });
}
