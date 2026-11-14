import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, realpathSync, renameSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { join, sep } from 'node:path';
import { PR_LIMITS, validateRelativePath } from './projectReadService.js';

/**
 * C07 RUN-SCOPED PROJECT VIEW (SW-077). Provider-neutral; Node built-ins and the C07 path policy only.
 *
 * The trusted daemon materialises, for ONE run of ONE project under ONE grant, a private COPY of only the material the project-read policy would ever serve: regular files, no links or
 * junctions, no hard-link aliases, no Git internals, no credentials, no nested repositories, bounded in count and size. The agent process is then pointed at the COPY (working directory and
 * reader root) and is never granted the original project by this mechanism. Consequences, each pinned by tests:
 *   - a bypass of the reader (any tool the model might reach) can only reveal bytes the policy already allowed: the withheld material is not on the agent's side of the boundary at all;
 *   - the view is a snapshot: a later change to the source never changes an already approved view (copies, not links: NTFS hard links share one security descriptor and one content);
 *   - the view is integrity-checkable: a manifest OUTSIDE the view (not readable by the agent) records every file's SHA-256, size and source identity; verifyProjectView() recomputes them and
 *     requires the EXACT file set;
 *   - the view dies with the run: removeProjectView() on release/revocation and purgeProjectViews() at daemon start.
 * ROOT MARKER: the reviewed process host only accepts an approved root that contains a `.git` entry. The view therefore carries an EMPTY `.git` directory created by the daemon: it holds no Git data (no
 * objects, config or refs), is recorded in the manifest (`rootMarker`) and is re-verified to be empty. The reader refuses `.git` paths anyway, so it is never served.
 * It does NOT touch, loosen or tighten the ACL of the original project. Whether a project the operator registered earlier still carries a RESTRICTED read grant is operator state; the
 * acceptance probes measure it (a project without that grant is unreadable to the agent, a project with it is still readable by the agent directly - the view does not change that fact).
 */

export const PROJECT_VIEW_LIMITS = Object.freeze({ maxFiles: 512, maxFileBytes: PR_LIMITS.maxFileBytes, maxTotalBytes: 8 * 1024 * 1024, maxDepth: 16 });

/** Qualification admission sees every raw entry, including names withheld from disclosure. Never execute them. */
export function assertInstalledIndexSource(projectRoot:string,relativeSource:string):void {
  if(!validateRelativePath(relativeSource,{allowRoot:false}).ok)throw new Error('INDEX_SOURCE_POLICY_REFUSED');
  const root=join(projectRoot,...relativeSource.split('/'));
  if(realpathSync.native(root).toLowerCase()!==root.toLowerCase()||lstatSync(root).isSymbolicLink())throw new Error('INDEX_SOURCE_ALIAS_REFUSED');
  let files=0,total=0;
  function walk(dir:string,depth:number){
    if(depth>16)throw new Error('INDEX_SOURCE_BOUNDS');
    for(const name of readdirSync(dir).sort()){
      const path=join(dir,name),rel=path.slice(projectRoot.length+1).replaceAll('\\','/'),st=lstatSync(path);
      if(!validateRelativePath(rel,{allowRoot:false}).ok)throw new Error('INDEX_SOURCE_POLICY_REFUSED');
      if(st.isSymbolicLink()||realpathSync.native(path).toLowerCase()!==path.toLowerCase())throw new Error('INDEX_SOURCE_ALIAS_REFUSED');
      if(st.isDirectory()){walk(path,depth+1);continue;}
      if(!st.isFile()||st.nlink!==1||! /\.(ts|tsx)$/.test(name))throw new Error('INDEX_SOURCE_UNQUALIFIED');
      total+=st.size;if(++files>4096||st.size>PR_LIMITS.maxFileBytes||total>32*1024*1024)throw new Error('INDEX_SOURCE_BOUNDS');
    }
  }walk(root,0);if(!files)throw new Error('INDEX_SOURCE_EMPTY');
}

/** Read-only effect observation using the existing C07 path/handle policy. Not OS confinement. */
export function observeProjectSource(sourceRoot:string): {digest:string;files:readonly ProjectViewFileRecord[]} {
  if(realpathSync.native(sourceRoot).toLowerCase()!==sourceRoot.toLowerCase()||lstatSync(sourceRoot).isSymbolicLink())throw new Error('SOURCE_INVALID');
  const files:ProjectViewFileRecord[]=[];let total=0;
  function walk(dir:string,parts:string[]){
    if(parts.length>16)throw new Error('SOURCE_OBSERVATION_BOUNDS');
    for(const name of readdirSync(dir).sort()){
      if(['node_modules','dist','coverage','.cache'].includes(name))continue;
      const rel=[...parts,name].join('/');if(!validateRelativePath(rel,{allowRoot:false}).ok)continue;
      const path=join(dir,name),st=lstatSync(path,{bigint:true});
      if(st.isSymbolicLink())throw new Error('SOURCE_ALIAS_REFUSED');
      if(st.isDirectory()){if(existsSync(join(path,'.git')))throw new Error('NESTED_PROJECT_REFUSED');walk(path,[...parts,name]);continue;}
      if(!st.isFile()||st.nlink!==1n||st.size>BigInt(PR_LIMITS.maxFileBytes)||files.length>=4096)throw new Error('SOURCE_OBSERVATION_BOUNDS');
      total+=Number(st.size);if(total>32*1024*1024)throw new Error('SOURCE_OBSERVATION_BOUNDS');
      const got=readFully(path,idOf(st),Number(st.size));if(!got)throw new Error('SOURCE_CHANGED_DURING_READ');
      files.push({rel,bytes:got.bytes.length,sha256:sha256(got.bytes),sourceIdentity:idOf(st),sourceMtimeMs:got.sourceMtimeMs});
    }
  }walk(sourceRoot,[]);
  return {digest:sha256(JSON.stringify(files.map(f=>[f.rel,f.sha256,f.bytes,f.sourceIdentity]))),files};
}

/** Verify the fixed generated index's actual source identity and freshness before returning its digest. */
export function observeInstalledIndex(sourceRoot:string): {digest:string;files:readonly ProjectViewFileRecord[]} {
  const root=join(sourceRoot,'.my-dev-kit');
  if(lstatSync(root).isSymbolicLink()||realpathSync.native(root).toLowerCase()!==root.toLowerCase())throw new Error('INDEX_ALIAS_REFUSED');
  const bytes=readFileSync(join(root,'cache-metadata.json'));if(bytes.length>4*1024*1024)throw new Error('INDEX_BOUNDS');
  const meta=JSON.parse(bytes.toString('utf8'));
  if(typeof meta.projectRoot!=='string'||meta.projectRoot.replaceAll('\\','/').toLowerCase()!==sourceRoot.replaceAll('\\','/').toLowerCase()||meta.packageVersion!=='1.15.0'||!Array.isArray(meta.files)||meta.files.length>4096)throw new Error('INDEX_IDENTITY_REFUSED');
  const source=observeProjectSource(sourceRoot),lookup=new Map(source.files.map(f=>[f.rel,f]));
  for(const item of meta.files){if(!item||typeof item.path!=='string'||!validateRelativePath(item.path,{allowRoot:false}).ok||lookup.get(item.path)?.sha256!==item.contentHash)throw new Error('INDEX_STALE');}
  if(!Array.isArray(meta.sourceRoots)||!meta.sourceRoots.length||meta.sourceRoots.some((r:unknown)=>typeof r!=='string'||!validateRelativePath(r,{allowRoot:false}).ok))throw new Error('INDEX_SOURCE_ROOT_REFUSED');
  for(const root of meta.sourceRoots)assertInstalledIndexSource(sourceRoot,root);
  const expected=source.files.filter(f=>meta.sourceRoots.some((r:string)=>f.rel===r||f.rel.startsWith(r+'/'))&&/\.(ts|tsx)$/.test(f.rel)&&!f.rel.endsWith('.d.ts')).map(f=>f.rel).sort();
  if(JSON.stringify(expected)!==JSON.stringify(meta.files.map((f:{path:string})=>f.path).sort()))throw new Error('INDEX_STALE_FILE_SET');
  return {digest:observeGeneratedIndex(sourceRoot),files:source.files};
}

/** Bound and reject aliases in the fixed output before writes, including a stale index. */
export function observeGeneratedIndex(sourceRoot:string):string {
  const root=join(sourceRoot,'.my-dev-kit');if(lstatSync(root).isSymbolicLink()||realpathSync.native(root).toLowerCase()!==root.toLowerCase())throw new Error('INDEX_ALIAS_REFUSED');
  const hashes:string[]=[];let total=0;
  function walk(dir:string,depth:number){
    if(depth>8)throw new Error('INDEX_BOUNDS');
    for(const name of readdirSync(dir).sort()){
      const path=join(dir,name),st=lstatSync(path);if(st.isSymbolicLink())throw new Error('INDEX_ALIAS_REFUSED');
      if(st.isDirectory()){walk(path,depth+1);continue;}
      if(!st.isFile()||st.nlink!==1||st.size>32*1024*1024||hashes.length>=4000)throw new Error('INDEX_BOUNDS');
      total+=st.size;if(total>128*1024*1024)throw new Error('INDEX_BOUNDS');hashes.push(path.slice(root.length+1).replaceAll('\\','/')+'\t'+sha256(readFileSync(path)));
    }
  }walk(root,0);return sha256(hashes.join('\n'));
}

export interface ProjectViewFileRecord { readonly rel: string; readonly bytes: number; readonly sha256: string; readonly sourceIdentity: string; readonly sourceMtimeMs: number }
export interface ProjectViewManifest {
  readonly schema: 'my-centcom.project-view/1';
  readonly viewId: string; readonly projectId: string; readonly runId: string; readonly grantId: string;
  readonly sourceRootSha256: string; readonly createdAt: string; readonly expiresAt: string;
  readonly files: readonly ProjectViewFileRecord[];
  readonly omitted: Readonly<Record<string, number>>;
  readonly rootMarker: '.git (empty directory)';
}
export type ProjectViewDenied = 'SOURCE_INVALID' | 'VIEW_LIMIT_EXCEEDED' | 'VIEW_IO_FAILED' | 'VIEW_ID_INVALID';
export type ProjectViewResult =
  | { readonly ok: true; readonly viewId: string; readonly root: string; readonly manifestPath: string; readonly manifestSha256: string; readonly files: number; readonly bytes: number; readonly omitted: Readonly<Record<string, number>> }
  | { readonly ok: false; readonly code: ProjectViewDenied };

const sha256 = (b: Uint8Array | string): string => createHash('sha256').update(b).digest('hex');
const VIEW_ID = /^view\.[A-Za-z0-9_-]{16,40}$/;
const idOf = (st: { dev: bigint; ino: bigint }): string => `${st.dev.toString(16)}:${st.ino.toString(16)}`;
const manifestDirOf = (viewsRoot: string): string => `${viewsRoot}.manifests`;
export const manifestPathOf = (viewsRoot: string, viewId: string): string => join(manifestDirOf(viewsRoot), `${viewId}.json`);

function readFully(path: string, expectedIdentity: string, size: number): { bytes: Buffer; sourceMtimeMs: number } | undefined {
  let fd = -1;
  try {
    fd = openSync(path, 'r');
    const st = fstatSync(fd, { bigint: true });
    if (!st.isFile() || idOf(st) !== expectedIdentity || Number(st.size) !== size || st.nlink !== 1n) return undefined;
    const buf = Buffer.alloc(size);
    let n = 0;
    while (n < size) { const r = readSync(fd, buf, n, size - n, n); if (r <= 0) break; n += r; }
    const extra = Buffer.alloc(1);
    if (n !== size || readSync(fd, extra, 0, 1, size) !== 0) return undefined; // shrank or grew while being copied
    const st2 = fstatSync(fd, { bigint: true });
    if (Number(st2.size) !== size || st2.mtimeNs !== st.mtimeNs) return undefined;
    return { bytes: buf, sourceMtimeMs: Number(st.mtimeMs) };
  } catch { return undefined; } finally { if (fd >= 0) try { closeSync(fd); } catch { /* closed */ } }
}

/** Materialises the view. `sourceRoot` must be the canonical project root already established by the trusted authority; nothing else about the source is trusted. */
export function materializeProjectView(o: { sourceRoot: string; viewsRoot: string; projectId: string; runId: string; grantId: string; expiresAt: string; now?: () => number; viewId?: string }): ProjectViewResult {
  const now = o.now ?? Date.now;
  const viewId = o.viewId ?? `view.${randomBytes(18).toString('base64url')}`;
  if (!VIEW_ID.test(viewId)) return { ok: false, code: 'VIEW_ID_INVALID' };
  let source: string;
  try {
    const st = lstatSync(o.sourceRoot);
    if (!st.isDirectory() || st.isSymbolicLink()) return { ok: false, code: 'SOURCE_INVALID' };
    source = realpathSync.native(o.sourceRoot);
    if (process.platform === 'win32' ? source.toLowerCase() !== o.sourceRoot.toLowerCase() : source !== o.sourceRoot) return { ok: false, code: 'SOURCE_INVALID' };
  } catch { return { ok: false, code: 'SOURCE_INVALID' }; }

  const omitted: Record<string, number> = {};
  const skip = (why: string): void => { omitted[why] = (omitted[why] ?? 0) + 1; };
  const files: Array<ProjectViewFileRecord & { bytesBuf: Buffer }> = [];
  let total = 0; let overLimit = false;

  const walk = (dir: string, rel: string[]): void => {
    if (overLimit) return;
    if (rel.length >= PROJECT_VIEW_LIMITS.maxDepth) { skip('depth'); return; }
    let names: string[];
    try { names = readdirSync(dir).sort(); } catch { skip('unreadable_directory'); return; }
    for (const name of names) {
      const parts = [...rel, name];
      const full = join(dir, name);
      let st; try { st = lstatSync(full, { bigint: true }); } catch { skip('vanished'); continue; }
      if (st.isSymbolicLink()) { skip('link_or_junction'); continue; }
      const policy = validateRelativePath(parts.join('/'), { allowRoot: false });
      if (!policy.ok) { skip(parts.length === 1 && name.toLowerCase() === '.git' ? 'git_internals' : 'policy_withheld'); continue; }
      if (st.isDirectory()) {
        if (existsSync(join(full, '.git'))) { skip('nested_repository'); continue; }
        walk(full, parts); continue;
      }
      if (!st.isFile()) { skip('not_regular_file'); continue; }
      if (st.nlink !== 1n) { skip('hard_link_alias'); continue; }
      const size = Number(st.size);
      if (size > PROJECT_VIEW_LIMITS.maxFileBytes) { skip('oversize'); continue; }
      if (files.length >= PROJECT_VIEW_LIMITS.maxFiles || total + size > PROJECT_VIEW_LIMITS.maxTotalBytes) { overLimit = true; return; }
      const got = readFully(full, idOf(st), size);
      if (!got) { skip('changed_during_copy'); continue; }
      total += size;
      files.push({ rel: parts.join('/'), bytes: size, sha256: sha256(got.bytes), sourceIdentity: idOf(st), sourceMtimeMs: got.sourceMtimeMs, bytesBuf: got.bytes });
    }
  };
  walk(source, []);
  if (overLimit) return { ok: false, code: 'VIEW_LIMIT_EXCEEDED' };

  const root = join(o.viewsRoot, viewId);
  const manifestFile = manifestPathOf(o.viewsRoot, viewId);
  try {
    mkdirSync(o.viewsRoot, { recursive: true }); mkdirSync(manifestDirOf(o.viewsRoot), { recursive: true });
    mkdirSync(root);
    for (const f of files) {
      const to = join(root, ...f.rel.split('/'));
      mkdirSync(join(to, '..'), { recursive: true });
      writeFileSync(to, f.bytesBuf, { flag: 'wx' });
      try { chmodSync(to, 0o444); } catch { /* ACLs, not mode bits, protect the file on Windows */ }
    }
    mkdirSync(join(root, '.git')); // empty root marker, see the header
    const manifest: ProjectViewManifest = {
      schema: 'my-centcom.project-view/1', viewId, projectId: o.projectId, runId: o.runId, grantId: o.grantId, sourceRootSha256: sha256(source.toLowerCase()),
      createdAt: new Date(now()).toISOString(), expiresAt: o.expiresAt, files: files.map(({ bytesBuf: _b, ...r }) => r), omitted, rootMarker: '.git (empty directory)',
    };
    const text = JSON.stringify(manifest);
    const tmp = `${manifestFile}.tmp`;
    writeFileSync(tmp, text, { encoding: 'utf8', flag: 'wx' }); renameSync(tmp, manifestFile);
    return { ok: true, viewId, root: realpathSync.native(root), manifestPath: manifestFile, manifestSha256: sha256(text), files: files.length, bytes: total, omitted };
  } catch {
    try { rmSync(root, { recursive: true, force: true }); rmSync(manifestFile, { force: true }); } catch { /* best effort */ }
    return { ok: false, code: 'VIEW_IO_FAILED' };
  }
}

export interface ProjectViewVerification { readonly ok: boolean; readonly problems: readonly string[]; readonly files: number }

/** Recomputes every digest and requires the EXACT file set of the manifest (no extra file, no missing file, no link, no changed byte). */
export function verifyProjectView(o: { viewsRoot: string; viewId: string; expectedManifestSha256?: string }): ProjectViewVerification {
  const problems: string[] = [];
  if (!VIEW_ID.test(o.viewId)) return { ok: false, problems: ['view id invalid'], files: 0 };
  let text: string; let manifest: ProjectViewManifest;
  try { text = readFileSync(manifestPathOf(o.viewsRoot, o.viewId), 'utf8'); manifest = JSON.parse(text) as ProjectViewManifest; } catch { return { ok: false, problems: ['manifest unreadable'], files: 0 }; }
  if (o.expectedManifestSha256 !== undefined && sha256(text) !== o.expectedManifestSha256) problems.push('manifest changed');
  if (manifest.schema !== 'my-centcom.project-view/1' || manifest.viewId !== o.viewId) problems.push('manifest identity');
  const root = join(o.viewsRoot, o.viewId);
  const seen = new Set<string>();
  const walk = (dir: string, rel: string[]): void => {
    let names: string[]; try { names = readdirSync(dir); } catch { problems.push('unreadable directory'); return; }
    for (const n of names) {
      const full = join(dir, n); const parts = [...rel, n];
      let st; try { st = lstatSync(full); } catch { problems.push('vanished ' + parts.join('/')); continue; }
      if (st.isSymbolicLink()) { problems.push('link ' + parts.join('/')); continue; }
      if (st.isDirectory()) { if (rel.length === 0 && n === '.git') { try { if (readdirSync(full).length !== 0) problems.push('root marker is not empty'); } catch { problems.push('root marker unreadable'); } continue; } walk(full, parts); continue; }
      if (!st.isFile()) { problems.push('not a regular file ' + parts.join('/')); continue; }
      seen.add(parts.join('/'));
    }
  };
  if (!existsSync(root)) problems.push('view directory missing'); else { walk(root, []); if (!existsSync(join(root, '.git'))) problems.push('root marker missing'); }
  const want = new Map(manifest.files.map((f) => [f.rel, f]));
  for (const rel of seen) if (!want.has(rel)) problems.push('unexpected file ' + rel);
  for (const [rel, f] of want) {
    if (!seen.has(rel)) { problems.push('missing file ' + rel); continue; }
    try { const b = readFileSync(join(root, ...rel.split('/'))); if (b.length !== f.bytes || sha256(b) !== f.sha256) problems.push('content changed ' + rel); } catch { problems.push('unreadable ' + rel); }
  }
  return { ok: problems.length === 0, problems, files: want.size };
}

/** Removes one view and its manifest. Returns whether anything was removed. Refuses ids that are not generated view ids (no path is ever built from other input). */
export function removeProjectView(viewsRoot: string, viewId: string): boolean {
  if (!VIEW_ID.test(viewId)) return false;
  let any = false;
  const root = join(viewsRoot, viewId);
  if (existsSync(root)) { try { rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); any = true; } catch { /* reported by existence below */ } }
  const m = manifestPathOf(viewsRoot, viewId);
  if (existsSync(m)) { try { rmSync(m, { force: true }); any = true; } catch { /* best effort */ } }
  return any;
}

/** Daemon start: every view and manifest left by a previous incarnation belongs to a run that cannot resume. Returns the number of views removed. */
export function purgeProjectViews(viewsRoot: string): number {
  let n = 0;
  for (const dir of [viewsRoot, manifestDirOf(viewsRoot)]) {
    let names: string[]; try { names = readdirSync(dir); } catch { continue; }
    for (const name of names) {
      const id = name.replace(/\.json(\.tmp)?$/, '');
      if (!VIEW_ID.test(id)) continue; // never touch anything that is not a generated view artifact
      try { rmSync(join(dir, name), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); if (dir === viewsRoot) n += 1; } catch { /* retried at the next start */ }
    }
  }
  return n;
}

export const isInsideView = (viewRoot: string, p: string): boolean => (p.toLowerCase() + sep).startsWith(viewRoot.toLowerCase() + sep);
