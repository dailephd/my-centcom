import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join } from 'node:path';
import { PR_LIMITS, readProjectFileWhole, walkProjectPath } from './projectReadService.js';
import type { CpProposal } from './changeProposal.js';

/**
 * C07 INDEPENDENT GIT EVIDENCE (SW-080). The trusted stage that establishes, WITHOUT asking the model, what a run actually changed:
 * initial and final HEAD, working-tree status, the exact set of changed paths with the SHA-256 of their bytes, a digest of the tracked diff, and whether all of that equals the
 * approved proposal. It also owns the two Git write operations of the workflow (creating the run workspace and the explicitly authorized commit).
 *
 * The pinned git executable comes only from trusted composition; every call is shell:false, windowsHide, time- and output-bounded, with a fresh environment (no user or global Git
 * configuration, no prompts) and with filters, fsmonitor, hooks and line-ending conversion switched off so that the bytes on disk are the bytes that are compared.
 * Nothing here reads a model's description of a change.
 */

const WIN = process.platform === 'win32';
const sha = (b: string | Uint8Array): string => createHash('sha256').update(b).digest('hex');
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const sameFs = (a: string, b: string): boolean => (WIN ? a.toLowerCase() === b.toLowerCase() : a === b);

export interface GitChange { readonly path: string; readonly sha256: string | null; readonly xy: string }
export interface GitEvidence {
  readonly baseHead: string;
  readonly headNow: string;
  readonly headUnchanged: boolean;
  readonly clean: boolean;
  readonly changes: readonly GitChange[];
  readonly diffSha256: string;
  readonly treeSha256: string;
  readonly match: boolean;
  readonly expected: readonly { path: string; sha256: string | null }[];
  readonly unexpected: readonly string[];
  readonly missing: readonly string[];
  readonly mismatched: readonly string[];
  readonly unreadable: readonly string[];
}
export type GitFail = { readonly ok: false; readonly code: 'GIT_UNAVAILABLE' | 'GIT_FAILED' | 'ROOT_INVALID' | 'DIRTY' | 'HEAD_CHANGED' | 'WORKSPACE_EXISTS' | 'OUTPUT_INVALID'; readonly detail?: string };

export interface GitEvidenceService {
  headOf(root: string): string | undefined;
  statusOf(root: string): { ok: true; entries: readonly { xy: string; path: string }[] } | GitFail;
  createWorkspace(srcRoot: string, destRoot: string): { ok: true; head: string } | GitFail;
  observe(root: string, baseHead: string, proposal?: CpProposal): { ok: true; evidence: GitEvidence } | GitFail;
  commit(i: { root: string; baseHead: string; paths: readonly string[]; message: string }): { ok: true; commit: string; parent: string; files: readonly string[] } | GitFail;
}

export function createGitEvidence(cfg: { gitExecutablePath: string; timeoutMs?: number }): GitEvidenceService {
  const git = cfg.gitExecutablePath;
  if (typeof git !== 'string' || !isAbsolute(git) || CONTROL.test(git) || git.split(/[\\/]+/).includes('..')) throw new Error('GIT_EVIDENCE_CONFIG_INVALID');
  try { const st = lstatSync(git); if (!st.isFile() || st.isSymbolicLink()) throw new Error('alias'); } catch { throw new Error('GIT_EVIDENCE_CONFIG_INVALID'); }
  const timeout = cfg.timeoutMs ?? 30_000;
  const env: Record<string, string> = { GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: WIN ? 'NUL' : '/dev/null' };
  if (WIN && typeof process.env.SystemRoot === 'string') env.SystemRoot = process.env.SystemRoot;
  const SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-c', 'core.hooksPath=' + (WIN ? 'NUL' : '/dev/null'), '-c', 'core.autocrlf=false', '-c', 'core.safecrlf=false', '-c', 'core.quotepath=false'];
  type Out = { code: number | 'SPAWN'; out: string };
  const rawRun = (cwd: string, args: readonly string[]): Out => {
    const r = spawnSync(git, [...SAFE, ...args], { cwd, env, shell: false, windowsHide: true, timeout, maxBuffer: 32 * 1024 * 1024, encoding: 'utf8' });
    if (r.error) return { code: 'SPAWN', out: '' };
    return { code: r.status ?? -1, out: r.stdout ?? '' };
  };
  const run = (cwd: string, args: readonly string[]): Out => {
    // Local attributes can select executable clean/smudge/textconv filters even for status/diff.
    // Inspect configuration without includes before any Git inspection; never execute those filters.
    const config = rawRun(cwd, ['config', '--local', '--no-includes', '--list']);
    if (config.code === 0 && config.out.split(/\r?\n/).some(line => /^(filter\.|include\.|includeif\.|diff\..*\.(command|textconv)=|core\.worktree=)/i.test(line))) return { code: -1, out: '' };
    if (config.code !== 0 && existsSync(join(cwd, '.git'))) return { code: -1, out: '' };
    return rawRun(cwd, args);
  };
  const canon = (root: string): string | undefined => {
    try {
      if (typeof root !== 'string' || !isAbsolute(root) || CONTROL.test(root)) return undefined;
      const st = lstatSync(root); if (!st.isDirectory() || st.isSymbolicLink()) return undefined;
      const real = realpathSync.native(root).replace(/[\\/]+$/, '');
      return sameFs(real, root.replace(/[\\/]+$/, '')) ? real : undefined;
    } catch { return undefined; }
  };
  const headOf = (root: string): string | undefined => { const r = run(root, ['rev-parse', '--verify', '--quiet', 'HEAD']); return r.code === 0 ? r.out.trim() : undefined; };
  const statusOf = (root: string): { ok: true; entries: { xy: string; path: string }[] } | GitFail => {
    const c = canon(root); if (!c) return { ok: false, code: 'ROOT_INVALID' };
    const r = run(c, ['status', '--porcelain=v1', '-z', '--untracked-files=all', '--no-renames']);
    if (r.code === 'SPAWN') return { ok: false, code: 'GIT_UNAVAILABLE' };
    if (r.code !== 0) return { ok: false, code: 'GIT_FAILED' };
    const entries: { xy: string; path: string }[] = [];
    for (const e of r.out.split('\0')) {
      if (e.length === 0) continue;
      if (e.length < 4 || e[2] !== ' ' || CONTROL.test(e.slice(3))) return { ok: false, code: 'OUTPUT_INVALID' };
      entries.push({ xy: e.slice(0, 2), path: e.slice(3) });
    }
    return { ok: true, entries };
  };

  /** Hash of one changed path's current bytes through the same no-link, no-alias walk the readers use. null = the path does not exist. */
  const shaOf = (root: string, rel: string): string | null | 'UNREADABLE' => {
    const segs = rel.split('/');
    const n = walkProjectPath(root, segs, 'file');
    if (!n.ok) return n.code === 'PATH_NOT_FOUND' ? null : 'UNREADABLE';
    const w = readProjectFileWhole(n.value, root, segs, PR_LIMITS.maxFileBytes);
    return w.ok ? sha(w.value.bytes) : 'UNREADABLE';
  };

  function createWorkspace(srcRoot: string, destRoot: string): { ok: true; head: string } | GitFail {
    const src = canon(srcRoot); if (!src) return { ok: false, code: 'ROOT_INVALID' };
    const st = statusOf(src); if (!st.ok) return st; if (st.entries.length > 0) return { ok: false, code: 'DIRTY' };
    const head = headOf(src); if (!head) return { ok: false, code: 'GIT_FAILED' };
    if (!isAbsolute(destRoot) || CONTROL.test(destRoot)) return { ok: false, code: 'ROOT_INVALID' };
    if (existsSync(destRoot) && readdirSync(destRoot).length > 0) return { ok: false, code: 'WORKSPACE_EXISTS' };
    mkdirSync(dirname(destRoot), { recursive: true });
    const c = run(dirname(destRoot), ['clone', '--local', '--no-hardlinks', '-q', '--', src, destRoot]);
    if (c.code !== 0) return { ok: false, code: c.code === 'SPAWN' ? 'GIT_UNAVAILABLE' : 'GIT_FAILED' };
    run(destRoot, ['remote', 'remove', 'origin']); // the workspace has no way to reach the source repository again
    const wh = headOf(destRoot);
    return wh === head ? { ok: true, head } : { ok: false, code: 'HEAD_CHANGED' };
  }

  function observe(root: string, baseHead: string, proposal?: CpProposal): { ok: true; evidence: GitEvidence } | GitFail {
    const c = canon(root); if (!c) return { ok: false, code: 'ROOT_INVALID' };
    const head = headOf(c); if (!head) return { ok: false, code: 'GIT_FAILED' };
    const st = statusOf(c); if (!st.ok) return st;
    const unreadable: string[] = [];
    const changes: GitChange[] = st.entries.map((e) => { const h = shaOf(c, e.path); if (h === 'UNREADABLE') { unreadable.push(e.path); return { path: e.path, sha256: null, xy: e.xy }; } return { path: e.path, sha256: h, xy: e.xy }; })
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const d = run(c, ['diff', '--binary', '--no-color', '--no-ext-diff', '--no-textconv', 'HEAD']);
    const diffSha256 = sha(d.code === 0 ? d.out : 'DIFF_UNAVAILABLE');
    const treeSha256 = sha(baseHead + '\n' + changes.map((x) => `${x.path}\0${x.sha256 ?? 'ABSENT'}`).join('\n'));
    const expectedMap = new Map<string, string | null>();
    if (proposal) {
      for (const o of proposal.operations) {
        if (o.op === 'create' || o.op === 'modify') expectedMap.set(o.path, o.contentSha256 ?? null);
        else if (o.op === 'delete') expectedMap.set(o.path, null);
        else { expectedMap.set(o.path, null); expectedMap.set(o.to as string, o.preimageSha256 ?? null); }
      }
    }
    const actualMap = new Map(changes.map((x) => [x.path, x.sha256]));
    const unexpected = [...actualMap.keys()].filter((p) => proposal && !expectedMap.has(p));
    const missing = [...expectedMap.keys()].filter((p) => !actualMap.has(p));
    const mismatched = [...expectedMap.keys()].filter((p) => actualMap.has(p) && actualMap.get(p) !== expectedMap.get(p));
    const headUnchanged = head === baseHead;
    const evidence: GitEvidence = {
      baseHead, headNow: head, headUnchanged, clean: st.entries.length === 0, changes, diffSha256, treeSha256,
      match: !!proposal && d.code === 0 && headUnchanged && changes.every(c => c.xy === '??' || c.xy[0] === ' ') && unexpected.length === 0 && missing.length === 0 && mismatched.length === 0 && unreadable.length === 0,
      expected: [...expectedMap].map(([path, s]) => ({ path, sha256: s })), unexpected, missing, mismatched, unreadable,
    };
    return { ok: true, evidence };
  }

  function commit(i: { root: string; baseHead: string; paths: readonly string[]; message: string }): { ok: true; commit: string; parent: string; files: readonly string[] } | GitFail {
    const c = canon(i.root); if (!c) return { ok: false, code: 'ROOT_INVALID' };
    if (headOf(c) !== i.baseHead) return { ok: false, code: 'HEAD_CHANGED' };
    if (i.paths.length === 0 || i.paths.some((p) => typeof p !== 'string' || p.length === 0 || p.startsWith('-') || CONTROL.test(p) || p.includes('\\') || p.split('/').includes('..'))) return { ok: false, code: 'OUTPUT_INVALID' };
    const msg = i.message.replace(/[^\x20-\x7e\n]/g, '?').slice(0, 2000);
    // explicit-path staging only (never -A / .): exactly the approved paths
    const add = run(c, ['add', '-A', '--', ...i.paths]); if (add.code !== 0) return { ok: false, code: 'GIT_FAILED', detail: 'add' };
    const cm = run(c, ['-c', 'user.name=my-centcom', '-c', 'user.email=my-centcom@localhost.invalid', '-c', 'commit.gpgsign=false', 'commit', '--no-verify', '-q', '-m', msg]);
    if (cm.code !== 0) return { ok: false, code: 'GIT_FAILED', detail: 'commit' };
    const newHead = headOf(c); const parent = run(c, ['rev-parse', '--verify', '--quiet', 'HEAD^']);
    if (!newHead || parent.code !== 0 || parent.out.trim() !== i.baseHead) return { ok: false, code: 'GIT_FAILED', detail: 'parent' };
    const names = run(c, ['diff-tree', '--no-commit-id', '--name-only', '-r', '-z', '--no-renames', 'HEAD']);
    const files = names.out.split('\0').filter((x) => x.length > 0).sort();
    return { ok: true, commit: newHead, parent: parent.out.trim(), files };
  }

  return Object.freeze({ headOf, statusOf, createWorkspace, observe, commit });
}
