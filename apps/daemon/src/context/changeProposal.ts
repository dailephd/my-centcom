import { createHash } from 'node:crypto';
import { PR_LIMITS, readProjectFileWhole, validateRelativePath, walkProjectPath } from './projectReadService.js';

/**
 * C07 CHANGE PROPOSAL (SW-080). Provider-neutral, Node built-ins only (it is used by the small MCP adapter closure AND by the daemon's trusted workflow).
 *
 * A proposal is DATA: a bounded list of file operations with exact target paths and the SHA-256 of every file it expects to replace. It contains no command, no script to run, no
 * executable path and no argument for any process. Submitting one never modifies the project; it only yields a canonical form and a digest that every later step (approval, apply,
 * test, commit) is bound to. The same validator runs twice: at submission (feedback to the model, against the run's private view) and again, independently, in the daemon against
 * the live project when the proposal is ingested and when it is applied. Nothing the model says about a proposal is trusted.
 *
 * Operations (whole-file, so that the result is exactly the bytes that were approved):
 *   create  path, content                      the path must not exist; its parent directory must already exist
 *   modify  path, preimageSha256, content      replaces a regular file whose current SHA-256 equals preimageSha256
 *   delete  path, preimageSha256               removes such a file
 *   rename  path, to, preimageSha256           moves such a file unchanged to a path that does not exist
 */

export const CP_SCHEMA = 'my-centcom.change-proposal/1';
export const CP_LIMITS = Object.freeze({ maxOperations: 20, maxFileContentBytes: 65_536, maxTotalContentBytes: 262_144, maxSummaryChars: 500, maxCanonicalBytes: 450_000 });
/** Extensions a proposal may create or modify (source and documentation only; nothing a loader or shell would execute by itself). */
export const CP_ALLOWED_EXTENSIONS: readonly string[] = Object.freeze(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.md', '.txt', '.css', '.html']);
/** Names that give a project executable authority (script runners, package manifests, Git configuration, CI). Never writable through a proposal. */
const EXEC_CONFIG_NAMES = new Set(['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'tsconfig.json', 'jsconfig.json']);
const EXEC_CONFIG_DIRS = new Set(['node_modules', '.github', '.husky', '.vscode', '.idea', '.circleci', '.gitlab']);
/** Independent acceptance tests are the oracle for a change: a proposal may not edit them. Policy value, replaceable only by the trusted caller. */
export const CP_DEFAULT_PROTECTED_PREFIXES: readonly string[] = Object.freeze(['test/', 'tests/', '__tests__/', 'spec/']);

export type CpOp =
  | { readonly op: 'create'; readonly path: string; readonly content: string }
  | { readonly op: 'modify'; readonly path: string; readonly preimageSha256: string; readonly content: string }
  | { readonly op: 'delete'; readonly path: string; readonly preimageSha256: string }
  | { readonly op: 'rename'; readonly path: string; readonly to: string; readonly preimageSha256: string };

export interface CpNormalizedOp {
  readonly op: 'create' | 'modify' | 'delete' | 'rename';
  readonly path: string;
  readonly to?: string;
  readonly preimageSha256?: string;
  readonly content?: string;
  readonly contentSha256?: string;
  readonly contentBytes: number;
}
export interface CpProposal { readonly schema: typeof CP_SCHEMA; readonly summary: string; readonly operations: readonly CpNormalizedOp[] }
export interface CpEffect {
  readonly classification: 'write_project'; readonly destructive: boolean; readonly operations: number; readonly creates: number; readonly modifies: number; readonly deletes: number; readonly renames: number;
  readonly totalContentBytes: number; readonly paths: readonly string[];
}
export type CpDenied =
  | 'PROPOSAL_INVALID' | 'TOO_MANY_OPERATIONS' | 'TOO_LARGE' | 'CONTENT_INVALID' | 'EXTENSION_NOT_ALLOWED' | 'PATH_PROTECTED' | 'PATH_EXECUTION_CONFIG' | 'DUPLICATE_PATH' | 'PREIMAGE_REQUIRED'
  | 'PREIMAGE_MISMATCH' | 'TARGET_MISSING' | 'TARGET_EXISTS' | 'PARENT_MISSING' | 'RENAME_INVALID' | 'NO_CHANGE' | 'EMPTY_PROPOSAL' | 'PATH_REJECTED';
export type CpResult =
  | { readonly ok: true; readonly proposal: CpProposal; readonly canonicalJson: string; readonly digest: string; readonly effect: CpEffect }
  | { readonly ok: false; readonly code: CpDenied | string; readonly message: string; readonly index?: number };

const sha = (b: Uint8Array | string): string => createHash('sha256').update(b).digest('hex');
const SHA_RE = /^[a-f0-9]{64}$/;
const WIN = process.platform === 'win32';
const fold = (s: string): string => s.toLowerCase();
const fail = (code: CpDenied | string, message: string, index?: number): CpResult => ({ ok: false, code, message, ...(index === undefined ? {} : { index }) });
const CONTROL_OK = /[\u0000-\u0008\u000b\u000e-\u001f\u007f]/; // C0 controls other than \t \n \f \r, and DEL
const HI = '[' + String.fromCharCode(0xd800) + '-' + String.fromCharCode(0xdbff) + ']'; const LO = '[' + String.fromCharCode(0xdc00) + '-' + String.fromCharCode(0xdfff) + ']';
const LONE_SURROGATE = new RegExp(HI + '(?!' + LO + ')|(?<!' + HI + ')' + LO);
const hasLoneSurrogate = (s: string): boolean => LONE_SURROGATE.test(s);

function extOf(name: string): string { const i = name.lastIndexOf('.'); return i <= 0 ? '' : name.slice(i).toLowerCase(); }

/** Write-policy on a single validated relative path (read policy is already applied by validateRelativePath). */
function writePolicy(segs: readonly string[], protectedPrefixes: readonly string[]): CpDenied | undefined {
  const lower = segs.map(fold);
  const rel = lower.join('/');
  if (protectedPrefixes.some((p) => rel.startsWith(fold(p)) || rel + '/' === fold(p))) return 'PATH_PROTECTED';
  if (lower.some((s) => EXEC_CONFIG_DIRS.has(s)) || EXEC_CONFIG_NAMES.has(lower[lower.length - 1]) || lower.some((s) => s.startsWith('.git'))) return 'PATH_EXECUTION_CONFIG';
  if (!CP_ALLOWED_EXTENSIONS.includes(extOf(lower[lower.length - 1]))) return 'EXTENSION_NOT_ALLOWED';
  return undefined;
}

function textOk(content: unknown): string | undefined {
  if (typeof content !== 'string') return 'content must be a string';
  if (CONTROL_OK.test(content)) return 'content contains control characters';
  if (hasLoneSurrogate(content)) return 'content is not valid Unicode text';
  return undefined;
}

function ownKeys(o: unknown, required: readonly string[]): o is Record<string, unknown> {
  if (o === null || typeof o !== 'object' || Array.isArray(o)) return false;
  const proto = Object.getPrototypeOf(o);
  if (proto !== Object.prototype && proto !== null) return false;
  const ks = Object.keys(o);
  return ks.length === required.length && required.every((k) => ks.includes(k));
}

const ORDER: Readonly<Record<string, readonly string[]>> = Object.freeze({
  create: ['op', 'path', 'content'], modify: ['op', 'path', 'preimageSha256', 'content'], delete: ['op', 'path', 'preimageSha256'], rename: ['op', 'path', 'to', 'preimageSha256'],
});

export interface CpContext {
  /** Physical root against which preimages and targets are checked (the run's private view at submission, the live project in the daemon). */
  readonly root: string;
  readonly protectedPrefixes?: readonly string[];
}

/** Validates an untrusted proposal against `ctx.root` and returns its canonical form, digest and effect classification. Reads only; never writes. */
export function validateProposal(input: unknown, ctx: CpContext): CpResult {
  if (!ownKeys(input, ['summary', 'operations'])) return fail('PROPOSAL_INVALID', 'a proposal has exactly the keys summary and operations');
  const summary = input.summary;
  if (typeof summary !== 'string' || summary.length < 1 || summary.length > CP_LIMITS.maxSummaryChars || /[\u0000-\u001f\u007f]/.test(summary)) return fail('PROPOSAL_INVALID', 'summary must be 1-500 printable characters');
  const opsIn = input.operations;
  if (!Array.isArray(opsIn)) return fail('PROPOSAL_INVALID', 'operations must be an array');
  if (opsIn.length === 0) return fail('EMPTY_PROPOSAL', 'a proposal needs at least one operation');
  if (opsIn.length > CP_LIMITS.maxOperations) return fail('TOO_MANY_OPERATIONS', `at most ${CP_LIMITS.maxOperations} operations`);
  const prot = ctx.protectedPrefixes ?? CP_DEFAULT_PROTECTED_PREFIXES;
  const out: CpNormalizedOp[] = [];
  const seen = new Map<string, number>(); // case-folded path -> operation index (Windows and macOS file systems are case-insensitive)
  let total = 0;

  const segsOf = (p: unknown, i: number): { segs: readonly string[] } | CpResult => {
    const v = validateRelativePath(p, { allowRoot: false });
    if (!v.ok) return fail(v.code, v.message, i);
    const w = writePolicy(v.value, prot);
    if (w) return fail(w, w === 'PATH_PROTECTED' ? 'this path is protected from proposals' : w === 'PATH_EXECUTION_CONFIG' ? 'this file gives the project executable authority and cannot be changed by a proposal' : 'this file type cannot be changed by a proposal', i);
    return { segs: v.value };
  };
  const claim = (rel: string, i: number): CpResult | undefined => {
    const k = fold(rel);
    if (seen.has(k)) return fail('DUPLICATE_PATH', `path is used by more than one operation (also operation ${seen.get(k)})`, i);
    seen.set(k, i);
    return undefined;
  };
  const stat = (segs: readonly string[], i: number): { sha: string; size: number } | CpResult => {
    const n = walkProjectPath(ctx.root, segs, 'file');
    if (!n.ok) return n.code === 'PATH_NOT_FOUND' ? fail('TARGET_MISSING', 'the target file does not exist', i) : fail(n.code, n.message, i);
    const w = readProjectFileWhole(n.value, ctx.root, segs, PR_LIMITS.maxFileBytes);
    if (!w.ok) return fail(w.code, w.message, i);
    return { sha: sha(w.value.bytes), size: w.value.bytes.length };
  };
  const exists = (segs: readonly string[]): boolean | Extract<CpResult, { ok: false }> => {
    const n = walkProjectPath(ctx.root, segs, 'file');
    if (n.ok) return true;
    if (n.code === 'PATH_NOT_FOUND') return false;
    if (n.code === 'NOT_A_FILE') return true; // a directory (or other object) is there
    return { ok: false, code: n.code, message: n.message };
  };
  const parentOk = (segs: readonly string[], i: number): CpResult | undefined => {
    if (segs.length === 1) return undefined;
    const d = walkProjectPath(ctx.root, segs.slice(0, -1), 'directory');
    return d.ok ? undefined : fail('PARENT_MISSING', 'the parent directory must already exist inside the project', i);
  };

  for (let i = 0; i < opsIn.length; i += 1) {
    const raw: unknown = opsIn[i];
    const kind = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>).op : undefined;
    if (typeof kind !== 'string' || !(kind in ORDER)) return fail('PROPOSAL_INVALID', 'unknown operation kind', i);
    if (!ownKeys(raw, ORDER[kind])) return fail('PROPOSAL_INVALID', `a ${kind} operation has exactly the keys ${ORDER[kind].join(', ')}`, i);
    const o = raw;
    const s = segsOf(o.path, i); if (!('segs' in s)) return s;
    const rel = s.segs.join('/');
    const dup = claim(rel, i); if (dup) return dup;
    let pre: string | undefined;
    if (kind !== 'create') {
      if (typeof o.preimageSha256 !== 'string' || !SHA_RE.test(o.preimageSha256)) return fail('PREIMAGE_REQUIRED', 'preimageSha256 must be the 64-hex SHA-256 of the file being replaced', i);
      pre = o.preimageSha256;
    }
    if (kind === 'create' || kind === 'modify') {
      const bad = textOk(o.content); if (bad) return fail('CONTENT_INVALID', bad, i);
      const bytes = Buffer.byteLength(o.content as string, 'utf8');
      if (bytes > CP_LIMITS.maxFileContentBytes) return fail('TOO_LARGE', `content of one file is limited to ${CP_LIMITS.maxFileContentBytes} bytes`, i);
      total += bytes;
      if (total > CP_LIMITS.maxTotalContentBytes) return fail('TOO_LARGE', `total content is limited to ${CP_LIMITS.maxTotalContentBytes} bytes`, i);
    }
    if (kind === 'create') {
      const e = exists(s.segs); if (typeof e !== 'boolean') return { ...e, index: i };
      if (e) return fail('TARGET_EXISTS', 'the path already exists; use modify', i);
      const p = parentOk(s.segs, i); if (p) return p;
      out.push({ op: 'create', path: rel, content: o.content as string, contentSha256: sha(o.content as string), contentBytes: Buffer.byteLength(o.content as string, 'utf8') });
      continue;
    }
    const cur = stat(s.segs, i); if (!('sha' in cur)) return cur;
    if (cur.sha !== pre) return fail('PREIMAGE_MISMATCH', 'the file changed or the preimage hash is wrong; read the file again', i);
    if (kind === 'modify') {
      if (sha(o.content as string) === cur.sha) return fail('NO_CHANGE', 'the new content equals the current content', i);
      out.push({ op: 'modify', path: rel, preimageSha256: pre, content: o.content as string, contentSha256: sha(o.content as string), contentBytes: Buffer.byteLength(o.content as string, 'utf8') });
    } else if (kind === 'delete') {
      out.push({ op: 'delete', path: rel, preimageSha256: pre, contentBytes: 0 });
    } else {
      const t = segsOf(o.to, i); if (!('segs' in t)) return t;
      const trel = t.segs.join('/');
      if (fold(trel) === fold(rel)) return fail('RENAME_INVALID', 'a rename must change the path (case-only renames are not supported)', i);
      const d2 = claim(trel, i); if (d2) return d2;
      const e = exists(t.segs); if (typeof e !== 'boolean') return { ...e, index: i };
      if (e) return fail('TARGET_EXISTS', 'the rename target already exists', i);
      const p = parentOk(t.segs, i); if (p) return p;
      out.push({ op: 'rename', path: rel, to: trel, preimageSha256: pre, contentBytes: 0 });
    }
  }
  // canonical form: operations ordered by (folded path, kind); keys in fixed order; nothing optional is omitted or reordered
  const ordered = [...out].sort((a, b) => (fold(a.path) < fold(b.path) ? -1 : fold(a.path) > fold(b.path) ? 1 : a.op < b.op ? -1 : 1));
  const proposal: CpProposal = { schema: CP_SCHEMA, summary, operations: ordered };
  const canonicalJson = canonicalize(proposal);
  if (Buffer.byteLength(canonicalJson, 'utf8') > CP_LIMITS.maxCanonicalBytes) return fail('TOO_LARGE', 'the proposal is too large');
  const count = (k: string): number => ordered.filter((x) => x.op === k).length;
  const effect: CpEffect = { classification: 'write_project', destructive: count('delete') > 0, operations: ordered.length, creates: count('create'), modifies: count('modify'), deletes: count('delete'), renames: count('rename'),
    totalContentBytes: total, paths: ordered.flatMap((x) => (x.to ? [x.path, x.to] : [x.path])) };
  void WIN;
  return { ok: true, proposal, canonicalJson, digest: sha(canonicalJson), effect };
}

/** Fixed key order per operation: the same logical proposal always has the same bytes and the same digest. */
export function canonicalize(p: CpProposal): string {
  const op = (x: CpNormalizedOp): Record<string, unknown> => {
    const base: Record<string, unknown> = { op: x.op, path: x.path };
    if (x.to !== undefined) base.to = x.to;
    if (x.preimageSha256 !== undefined) base.preimageSha256 = x.preimageSha256;
    if (x.content !== undefined) base.content = x.content;
    return base;
  };
  return JSON.stringify({ schema: p.schema, summary: p.summary, operations: p.operations.map(op) });
}

/** Rebuilds the derived fields (content digests and sizes) that the canonical form deliberately omits, from the stored bytes themselves. The input must already be canonical. */
export function hydrateStored(canonicalJson: string): CpProposal {
  const o = JSON.parse(canonicalJson) as { schema: typeof CP_SCHEMA; summary: string; operations: Array<Record<string, unknown>> };
  return { schema: o.schema, summary: o.summary, operations: o.operations.map((x) => {
    const content = typeof x.content === 'string' ? x.content : undefined;
    return { ...x, ...(content !== undefined ? { contentSha256: sha(content) } : {}), contentBytes: content !== undefined ? Buffer.byteLength(content, 'utf8') : 0 } as unknown as CpNormalizedOp;
  }) };
}

/** Re-reads a stored canonical proposal as untrusted input (it is validated again, and must reproduce exactly the same canonical bytes). */
export function revalidateStored(canonicalJson: string, ctx: CpContext): CpResult {
  let o: unknown;
  try { o = JSON.parse(canonicalJson); } catch { return fail('PROPOSAL_INVALID', 'stored proposal is not JSON'); }
  if (o === null || typeof o !== 'object' || (o as Record<string, unknown>).schema !== CP_SCHEMA) return fail('PROPOSAL_INVALID', 'stored proposal has the wrong schema');
  const r = validateProposal({ summary: (o as Record<string, unknown>).summary, operations: (o as Record<string, unknown>).operations }, ctx);
  if (!r.ok) return r;
  if (r.canonicalJson !== canonicalJson) return fail('PROPOSAL_INVALID', 'stored proposal is not in canonical form');
  return r;
}
