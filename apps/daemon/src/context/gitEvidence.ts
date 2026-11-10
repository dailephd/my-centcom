import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync, readFileSync, openSync, closeSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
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
  branchOf(root:string):string;
  prepareCommit(i: { root: string; baseHead: string; proposal: CpProposal; indexFile: string; message: string }): { branch: string; candidate: string; tree: string; message: string; parent: string; indexSha256: string };
  finishCommit(i: { root: string; branch: string; candidate: string; parent: string; tree: string; message: string; proposal: CpProposal; indexSha256: string }, update: boolean): void;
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
  const env: Record<string, string> = { GIT_NO_REPLACE_OBJECTS:'1', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: WIN ? 'NUL' : '/dev/null' };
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
    const r = run(c, ['status', '--porcelain=v1', '-z', '--untracked-files=all', '--no-renames', '--ignore-submodules=all']);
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
    const d = run(c, ['diff', '--binary', '--no-color', '--no-ext-diff', '--no-textconv', '--ignore-submodules=all', 'HEAD']);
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

  const verifyGitStorage=(root:string):void=>{
    const base=join(root,'.git');if(!canon(root)||!lstatSync(base).isDirectory()||lstatSync(base).isSymbolicLink())throw Error('GIT_STORAGE_UNSAFE');
    const prefix=realpathSync.native(base)+ (WIN?'\\':'/');let count=0;
    const walk=(dir:string,depth:number):void=>{if(depth>12)throw Error('GIT_STORAGE_LIMIT');for(const name of readdirSync(dir)){if(++count>8192)throw Error('GIT_STORAGE_LIMIT');const file=join(dir,name),st=lstatSync(file),real=realpathSync.native(file);if(st.isSymbolicLink()||!(WIN?real.toLowerCase().startsWith(prefix.toLowerCase()):real.startsWith(prefix))||st.isFile()&&st.nlink>1)throw Error('GIT_STORAGE_UNSAFE');if(st.isDirectory())walk(file,depth+1);}};
    walk(base,0);if(existsSync(join(base,'objects','info','alternates'))||existsSync(join(base,'commondir')))throw Error('GIT_STORAGE_ALTERNATES');
  };
  const plumbing = (root: string, args: string[], input?: string | Buffer, extra: Record<string,string> = {}): string => {
    verifyGitStorage(root);
    const config = rawRun(root, ['config','--local','--no-includes','--list']);
    if (config.code !== 0 || config.out.split(/\r?\n/).some(l=>/^(filter\.|include|diff\.|gpg\.|commit\.gpgsign=true|core\.(worktree|sshcommand)=)/i.test(l))) throw Error('UNSAFE_GIT_CONFIG');
    const r=spawnSync(git,[...SAFE,'-c','commit.gpgsign=false',...args],{cwd:root,env:{...env,...extra},input,shell:false,windowsHide:true,timeout,maxBuffer:32*1024*1024,encoding:'utf8'});
    if(r.error||r.status!==0)throw Error('GIT_PLUMBING_FAILED');return r.stdout;
  };
  const indexHash=(root:string)=>existsSync(join(root,'.git','index'))?sha(readFileSync(join(root,'.git','index'))):sha('NO_INDEX');
  const branchOf=(root:string)=>{const b=plumbing(root,['symbolic-ref','--quiet','HEAD']).trim();if(!/^refs\/heads\/[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(b)||b.includes('..'))throw Error('BRANCH_INVALID');return b;};
  function prepareCommit(i: {root:string;baseHead:string;proposal:CpProposal;indexFile:string;message:string}) {
    if(!canon(i.root)||!isAbsolute(i.indexFile)||existsSync(i.indexFile)||!i.message.trim()||Buffer.byteLength(i.message)>2000||/[\u0000-\u0008\u000b-\u001f\u007f]/.test(i.message))throw Error('COMMIT_INPUT_INVALID');
    if(!lstatSync(join(i.root,'.git')).isDirectory()||lstatSync(join(i.root,'.git')).isSymbolicLink())throw Error('GIT_DIRECTORY_UNSUPPORTED');
    if(existsSync(join(i.root,'.git','index'))){const index=lstatSync(join(i.root,'.git','index'));if(!index.isFile()||index.isSymbolicLink()||index.nlink>1)throw Error('GIT_INDEX_UNSAFE');}
    const observed=observe(i.root,i.baseHead,i.proposal);if(!observed.ok||!observed.evidence.match)throw Error('COMMIT_WORKTREE_CHANGED');
    const branch=branchOf(i.root),indexSha256=indexHash(i.root),extra={GIT_INDEX_FILE:i.indexFile};mkdirSync(dirname(i.indexFile),{recursive:true});
    if(plumbing(i.root,['diff','--cached','--name-only','-z','--ignore-submodules=none','--no-ext-diff','--no-textconv',i.baseHead,'--']).length)throw Error('COMMIT_INDEX_CHANGED');
    if(plumbing(i.root,['status','--porcelain=v1','--ignored=matching','--untracked-files=all']).split(/\r?\n/).some(l=>l.startsWith('!!')))throw Error('COMMIT_IGNORED_FILES_UNREVIEWED');
    const entries=plumbing(i.root,['ls-tree','-r','-z',i.baseHead]).split('\0').filter(Boolean);const modes=new Map<string,string>();
    for(const e of entries){const m=/^(100644|100755) blob ([a-f0-9]{40,64})\t(.+)$/.exec(e);if(!m)throw Error('UNSUPPORTED_GIT_MODE');modes.set(m[3],m[1]);}
    plumbing(i.root,['read-tree',i.baseHead],undefined,extra);
    for(const o of i.proposal.operations){if(o.op==='rename'||o.op==='delete')throw Error('COMMIT_OPERATION_UNSUPPORTED');const seg=o.path.split('/'),n=walkProjectPath(i.root,seg,'file');if(!n.ok)throw Error('COMMIT_PATH_INVALID');const w=readProjectFileWhole(n.value,i.root,seg,PR_LIMITS.maxFileBytes);if(!w.ok||sha(w.value.bytes)!==o.contentSha256)throw Error('COMMIT_BYTES_CHANGED');const blob=plumbing(i.root,['hash-object','-w','--stdin','--no-filters'],w.value.bytes).trim();plumbing(i.root,['update-index','--add','--cacheinfo',modes.get(o.path)??'100644',blob,o.path],undefined,extra);}
    const tree=plumbing(i.root,['write-tree'],undefined,extra).trim();
    const changes=plumbing(i.root,['diff-tree','--no-commit-id','--name-only','-r','-z',i.baseHead,tree]).split('\0').filter(Boolean).sort();if(JSON.stringify(changes)!==JSON.stringify(i.proposal.operations.map(o=>o.path).sort()))throw Error('COMMIT_TREE_CHANGED');
    const identity={GIT_AUTHOR_NAME:'my-centcom',GIT_AUTHOR_EMAIL:'my-centcom@localhost.invalid',GIT_COMMITTER_NAME:'my-centcom',GIT_COMMITTER_EMAIL:'my-centcom@localhost.invalid'};
    const candidate=plumbing(i.root,['commit-tree',tree,'-p',i.baseHead],i.message.trim()+'\n',identity).trim();if(indexHash(i.root)!==indexSha256)throw Error('INDEX_CHANGED');
    return{branch,candidate,tree,message:i.message.trim()+'\n',parent:i.baseHead,indexSha256};
  }
  function finishCommit(i:{root:string;branch:string;candidate:string;parent:string;tree:string;message:string;proposal:CpProposal;indexSha256:string},update:boolean) {
    if(branchOf(i.root)!==i.branch)throw Error('COMMIT_BRANCH_CHANGED');
    const object=plumbing(i.root,['cat-file','commit',i.candidate]);const parts=object.split('\n\n'),headers=parts.shift()!;if(!headers.includes('tree '+i.tree+'\n')||headers.split('\n').filter(l=>l.startsWith('parent ')).join()!=='parent '+i.parent||!headers.includes('author my-centcom <my-centcom@localhost.invalid>')||parts.join('\n\n')!==i.message)throw Error('COMMIT_VERIFY_FAILED');
    for(const o of i.proposal.operations)if(sha(plumbing(i.root,['cat-file','blob',i.candidate+':'+o.path]))!==o.contentSha256)throw Error('COMMIT_BLOB_CHANGED');
    if(!headers.includes('committer my-centcom <my-centcom@localhost.invalid>'))throw Error('COMMIT_IDENTITY_CHANGED');
    const changed=plumbing(i.root,['diff-tree','--no-commit-id','--name-only','--no-renames','-r','-z',i.parent,i.candidate]).split('\0').filter(Boolean).sort();
    if(JSON.stringify(changed)!==JSON.stringify(i.proposal.operations.map(o=>o.path).sort()))throw Error('COMMIT_PATHS_CHANGED');
    if(update){const observed=observe(i.root,i.parent,i.proposal);if(!observed.ok||!observed.evidence.match||indexHash(i.root)!==i.indexSha256)throw Error('COMMIT_CONFLICT');plumbing(i.root,['update-ref',i.branch,i.candidate,i.parent]);}
    if(headOf(i.root)!==i.candidate)throw Error('COMMIT_CONFLICT');
    // Synchronize only the already-verified normal index to the committed tree, after CAS; never stage unrelated changes.
    const normal=join(i.root,'.git','index'),lock=normal+'.lock';
    if(indexHash(i.root)===i.indexSha256){
      const fd=openSync(lock,'wx');let moved=false;
      try{if(indexHash(i.root)!==i.indexSha256)throw Error('INDEX_CHANGED');
        const prepared=lock+'.prepared';if(existsSync(prepared))throw Error('INDEX_RECONCILIATION_UNRESOLVED');
        plumbing(i.root,['read-tree',i.candidate],undefined,{GIT_INDEX_FILE:prepared});
        if(indexHash(i.root)!==i.indexSha256)throw Error('INDEX_CHANGED');
        writeFileSync(fd,readFileSync(prepared));closeSync(fd);renameSync(lock,normal);moved=true;unlinkSync(prepared);
      }finally{if(!moved){try{closeSync(fd);}catch{}try{unlinkSync(lock);}catch{}}}
    }
    const st=statusOf(i.root);if(!st.ok||st.entries.length||plumbing(i.root,['diff','--cached','--name-only','-z','--ignore-submodules=none','--no-ext-diff','--no-textconv',i.candidate,'--']).length)throw Error('COMMIT_WORKTREE_NOT_CLEAN');
  }
  return Object.freeze({ headOf, statusOf, createWorkspace, observe, commit, prepareCommit, finishCommit, branchOf });
}
