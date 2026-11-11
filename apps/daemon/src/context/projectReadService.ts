import { createHash } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, fstatSync, lstatSync, openSync, opendirSync, readFileSync, readSync, realpathSync, statSync, truncateSync } from 'node:fs';
import { join, sep } from 'node:path';

/**
 * C07 BOUNDED PROJECT READ SERVICE (SW-074). Provider-neutral. Node built-ins only (the MCP adapter that serves it must stay a small, auditable closure).
 *
 * Authority model. The agent-visible surface is three READ-ONLY operations bound to one run-scoped capability. The capability descriptor is written by the daemon only after
 * C03 authorization and is read-only for the agent identity; THIS module re-reads and re-verifies it on EVERY request (digest pinned at start, expiry, run/project binding,
 * canonical root), so a revoked, replaced, deleted or expired capability stops working at the next call even though the server process is long-lived. Tool arguments are
 * untrusted: there is no root, project or run argument at all; a relative path is validated lexically, then walked component by component with lstat (no link, no alias),
 * then compared with the physical path, then opened and re-verified by handle identity before AND after the read. Nothing is written to the project. All filesystem work uses
 * real filesystem APIs; no shell, no command is ever built from agent input.
 *
 * Known limit (reported in SW-074): Node cannot open relative to a directory handle, so a directory swapped for a junction between the walk and the open is detected by the
 * post-read identity/realpath re-check, which DISCARDS the content (nothing is returned); it is not prevented at the OS level. Hard-linked files are refused wholesale.
 */

export const PR_PROTOCOL = 'my-centcom.project-read/1';
export const PR_LIMITS = Object.freeze({
  maxPathChars: 260, maxSegments: 32, maxSegmentChars: 120, maxFileBytes: 1_048_576, maxReadBytes: 32_768, defaultReadBytes: 16_384, maxListEntries: 200, defaultListEntries: 100,
  maxRequests: 200, maxTotalResponseBytes: 524_288, maxLifetimeMs: 15 * 60 * 1000, listScanCap: 2_000, maxDescriptorBytes: 8_192,
});
export const PR_TOOLS = ['list_project_entries', 'read_project_text', 'get_project_file_metadata'] as const;
export type PrTool = (typeof PR_TOOLS)[number];
/** SW-080: the proposal tool is separate from the read tools and only exists in a capability that lists it. */
export const PR_PROPOSE_TOOL = 'propose_change' as const;
export const PR_CAPABILITY_TOOLS: readonly string[] = Object.freeze([...PR_TOOLS, PR_PROPOSE_TOOL]);
export const PR_MAX_PROPOSALS_PER_CAPABILITY = 3;

export type PrDenial = { readonly ok: false; readonly code: string; readonly message: string };
export type PrResult<T> = { readonly ok: true; readonly value: T } | PrDenial;

const MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  CAPABILITY_INVALID: 'the project-read capability is not valid', CAPABILITY_EXPIRED: 'the project-read capability has expired', CAPABILITY_REVOKED: 'the project-read capability was revoked',
  CAPABILITY_MISMATCH: 'the project-read capability does not match this server', PROJECT_ROOT_INVALID: 'the approved project root is no longer valid',
  ARGUMENTS_INVALID: 'the arguments are not valid for this tool', PATH_INVALID: 'the path is not a valid project-relative path', PATH_TRAVERSAL: 'parent-directory segments are not allowed',
  PATH_ABSOLUTE: 'absolute paths are not allowed', PATH_ALTERNATE_SYNTAX: 'this path syntax is not allowed', PATH_DEVICE: 'device names are not allowed', PATH_STREAM: 'stream syntax is not allowed',
  PATH_DENIED_POLICY: 'this path is not available to project read access', PATH_NOT_FOUND: 'no such file or directory', PATH_ESCAPES_ROOT: 'the path resolves outside the approved project',
  PATH_LINK: 'links and aliases are not followed', PATH_HARDLINK: 'hard-linked files are not served', NOT_A_FILE: 'the path is not a regular file', NOT_A_DIRECTORY: 'the path is not a directory',
  FILE_TOO_LARGE: 'the file exceeds the size limit', BINARY_CONTENT: 'the file is not text', INVALID_ENCODING: 'the file is not valid UTF-8', OFFSET_INVALID: 'the offset or length is not on a character boundary',
  FILE_CHANGED_DURING_READ: 'the file changed while it was being read', REQUEST_BUDGET_EXHAUSTED: 'the request budget for this run is exhausted', RESPONSE_BUDGET_EXHAUSTED: 'the response budget for this run is exhausted',
  AUDIT_UNAVAILABLE: 'the audit record cannot be written, so nothing is served', TOOL_UNKNOWN: 'unknown tool', READ_FAILED: 'the read could not be completed',
  PROPOSAL_BUDGET_EXHAUSTED: 'the proposal budget for this run is exhausted', PROPOSAL_DUPLICATE: 'this exact proposal was already submitted', PROPOSAL_WRITE_FAILED: 'the proposal could not be recorded',
});
const deny = (code: string): PrDenial => ({ ok: false, code, message: MESSAGES[code] ?? 'denied' });

const WIN = process.platform === 'win32';
const same = (a: string, b: string): boolean => (WIN ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => (p.length > 3 ? p.replace(/[\\/]+$/, '') : p);
const sha256 = (b: Uint8Array | string): string => createHash('sha256').update(b).digest('hex');

// ---------- policy (code, not data: a capability can never widen it) ----------------------------------------------------------------------------
const DENY_DIRS = new Set(['.git', '.switchyard-data', '.switchyard-dev', '.my-dev-kit', '.my-dev-kit-orchestrator', '.my-dev-kit-workflow', '.my-dev-kit-context', '.ssh', '.aws', '.azure', '.gnupg', '.kube', '.docker', '.codex', '.claude']);
const DENY_FILES = new Set(['.npmrc', '.netrc', '.pypirc', '.git-credentials', '.htpasswd', 'auth.json', 'credentials', 'credentials.json', 'secrets.json', 'secret.json', 'terraform.tfstate', 'known_hosts']);
const DENY_NAME_RE = [/^\.env($|\.)/i, /^id_(rsa|dsa|ecdsa|ed25519)/i, /\.(pem|key|pfx|p12|jks|keystore|kdbx|ppk|tfvars)$/i];
const DEVICE_RE = new RegExp('^(con|prn|aux|nul|conin\\$|conout\\$|clock\\$|com[0-9' + String.fromCharCode(0xb9, 0xb2, 0xb3) + ']|lpt[0-9' + String.fromCharCode(0xb9, 0xb2, 0xb3) + '])$', 'i');
const BAD_RANGES: ReadonlyArray<readonly [number, number]> = [[0x200b, 0x200f], [0x2028, 0x2029], [0x202a, 0x202e], [0x2066, 0x2069], [0xfeff, 0xfeff]];
const BAD_CHARS = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f' + BAD_RANGES.map(([a, b]) => String.fromCharCode(a) + '-' + String.fromCharCode(b)).join('') + ']');
const WILDCARD = /[<>"|?*]/;

function policyDeniesName(name: string): boolean {
  const l = name.toLowerCase();
  return DENY_DIRS.has(l) || DENY_FILES.has(l) || DENY_NAME_RE.some((re) => re.test(l)) || /^git~\d/i.test(l);
}

/** Lexical validation of an agent-supplied relative path. Returns its segments (empty = the project root itself). */
export function validateRelativePath(p: unknown, opts: { allowRoot: boolean }): PrResult<readonly string[]> {
  if (typeof p !== 'string') return deny('PATH_INVALID');
  if (p === '' || p === '.') return opts.allowRoot ? { ok: true, value: [] } : deny('PATH_INVALID');
  if (p.length > PR_LIMITS.maxPathChars || BAD_CHARS.test(p) || p !== p.trim()) return deny('PATH_INVALID');
  if (/^[\\/]/.test(p) || /^[A-Za-z]:/.test(p)) return deny('PATH_ABSOLUTE');
  if (p.includes('\\')) return deny('PATH_ALTERNATE_SYNTAX');
  if (p.includes(':')) return deny('PATH_STREAM');
  const segs = p.split('/');
  if (segs.length > PR_LIMITS.maxSegments) return deny('PATH_INVALID');
  for (const s of segs) {
    if (s === '') return deny('PATH_INVALID');
    if (s === '..') return deny('PATH_TRAVERSAL');
    if (s === '.') return deny('PATH_INVALID');
    if (s.length > PR_LIMITS.maxSegmentChars) return deny('PATH_INVALID');
    if (WILDCARD.test(s) || /[. ]$/.test(s)) return deny('PATH_ALTERNATE_SYNTAX');
    if (DEVICE_RE.test(s.split('.')[0].trimEnd())) return deny('PATH_DEVICE');
    if (policyDeniesName(s)) return deny('PATH_DENIED_POLICY');
  }
  return { ok: true, value: segs };
}

// ---------- capability ------------------------------------------------------------------------------------------------------------------------------
export interface PrCapability {
  readonly protocol: string; readonly capabilityId: string; readonly projectId: string; readonly runId: string; readonly grantId: string; readonly canonicalRoot: string;
  readonly issuedAt: string; readonly expiresAt: string; readonly tools: readonly (PrTool | typeof PR_PROPOSE_TOOL)[]; readonly auditRequired: boolean;
  readonly limits: { readonly maxFileBytes: number; readonly maxReadBytes: number; readonly maxListEntries: number; readonly maxRequests: number; readonly maxTotalResponseBytes: number };
}
const KEYS = ['protocol', 'capabilityId', 'projectId', 'runId', 'grantId', 'canonicalRoot', 'issuedAt', 'expiresAt', 'tools', 'auditRequired', 'limits'];
const LKEYS = ['maxFileBytes', 'maxReadBytes', 'maxListEntries', 'maxRequests', 'maxTotalResponseBytes'];
const isoMs = (s: unknown): number => (typeof s === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(s) ? Date.parse(s) : NaN);

export function parseCapability(bytes: Uint8Array): PrCapability | undefined {
  let o: unknown;
  try { o = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { return undefined; }
  if (o === null || typeof o !== 'object' || Array.isArray(o)) return undefined;
  const r = o as Record<string, unknown>;
  const ks = Object.keys(r);
  if (ks.length !== KEYS.length || !KEYS.every((k) => ks.includes(k))) return undefined;
  const str = (k: string, max: number, re?: RegExp): boolean => typeof r[k] === 'string' && (r[k] as string).length > 0 && (r[k] as string).length <= max && (re ? re.test(r[k] as string) : true);
  if (r.protocol !== PR_PROTOCOL || !str('capabilityId', 80, /^cap\.[A-Za-z0-9_-]{16,64}$/) || !str('projectId', 200) || !str('runId', 200) || !str('grantId', 200) || !str('canonicalRoot', 1024)) return undefined;
  const issued = isoMs(r.issuedAt); const expires = isoMs(r.expiresAt);
  if (!(issued > 0) || !(expires > issued) || expires - issued > PR_LIMITS.maxLifetimeMs) return undefined;
  if (!Array.isArray(r.tools) || r.tools.length < 1 || r.tools.length > PR_CAPABILITY_TOOLS.length || !r.tools.every((t) => PR_CAPABILITY_TOOLS.includes(t as string)) || new Set(r.tools).size !== r.tools.length) return undefined;
  if (typeof r.auditRequired !== 'boolean') return undefined;
  const l = r.limits as Record<string, unknown> | null;
  if (l === null || typeof l !== 'object' || Array.isArray(l) || Object.keys(l).length !== LKEYS.length || !LKEYS.every((k) => Object.keys(l).includes(k))) return undefined;
  const lim = (k: string, max: number): boolean => Number.isInteger(l[k]) && (l[k] as number) > 0 && (l[k] as number) <= max;
  if (!lim('maxFileBytes', PR_LIMITS.maxFileBytes) || !lim('maxReadBytes', PR_LIMITS.maxReadBytes) || !lim('maxListEntries', PR_LIMITS.maxListEntries) || !lim('maxRequests', PR_LIMITS.maxRequests) || !lim('maxTotalResponseBytes', PR_LIMITS.maxTotalResponseBytes)) return undefined;
  return Object.freeze(JSON.parse(JSON.stringify(r))) as PrCapability;
}

/** Reads a small regular, non-link file fully. Returns undefined for anything else. */
function readSmallFile(path: string): Buffer | undefined {
  try {
    const st = lstatSync(path);
    if (!st.isFile() || st.isSymbolicLink() || st.size < 2 || st.size > PR_LIMITS.maxDescriptorBytes) return undefined;
    return readFileSync(path);
  } catch { return undefined; }
}

// ---------- audit (content-free, hash-chained, written BEFORE content is disclosed) ---------------------------------------------------------------------
export interface PrAuditRecordInput {
  event: 'SERVER_START' | 'TOOL_CALL' | 'SERVER_STOP'; tool?: string; decision?: 'ALLOWED' | 'DENIED'; code?: string; pathSha256?: string; pathDisplay?: string;
  fileSha256?: string; returnedSha256?: string; returnedBytes?: number; offset?: number;
}

function displayPath(p: unknown): string {
  // bounded, display-safe, never trusted: only for correlating a refusal in the evidence record
  const s = typeof p === 'string' ? p : JSON.stringify(p) ?? '';
  return s.replace(/[^\x20-\x7e]/g, '?').slice(0, 120);
}

export interface PrServiceConfig {
  capabilityPath: string;
  /** JSONL audit file (appended, hash-chained). Omit only in tests that do not need evidence. */
  auditPath?: string;
  now?: () => number;
  /** Expected binding supplied by the trusted launcher (never by the agent): when set, the descriptor must match. */
  expect?: { runId?: string; projectId?: string };
  /** SW-080: where propose_change records a validated proposal (an exclusive-create file the daemon later ingests and re-validates) and the validator that checks it against the capability root. Without it the tool does not exist. */
  propose?: { record: (fileName: string, text: string) => 'OK' | 'EXISTS' | 'FAILED'; validate: (input: unknown, root: string) => { ok: true; canonicalJson: string; digest: string; effect: unknown } | { ok: false; code: string; message: string } };
}

export interface PrService {
  readonly capabilityId: string;
  /** The tools this capability actually carries (the adapter lists exactly these). */
  readonly tools: readonly string[];
  call(tool: string, args: unknown): PrResult<Record<string, unknown>>;
  stop(): void;
}

type Node = { kind: 'file' | 'directory'; path: string; ino: string };
const idOf = (st: { dev: bigint; ino: bigint }): string => `${st.dev.toString(16)}:${st.ino.toString(16)}`;

/** Walks root + segments with lstat per component. No link, no alias, no nested repository, then compares with the physical path. */
export function walkProjectPath(root: string, segs: readonly string[], want: 'file' | 'directory'): PrResult<Node> {
  let cur = root;
  let st;
  try {
    for (let i = 0; i < segs.length; i += 1) {
      cur = join(cur, segs[i]);
      st = lstatSync(cur, { bigint: true });
      if (st.isSymbolicLink()) return deny('PATH_LINK');
      const last = i === segs.length - 1;
      if (!last && !st.isDirectory()) return deny('PATH_INVALID');
      // a directory that is itself a Git worktree root below the approved project is an unrelated/nested repository
      if (st.isDirectory()) { try { lstatSync(join(cur, '.git')); return deny('PATH_DENIED_POLICY'); } catch { /* no nested repository */ } }
    }
    if (segs.length === 0) st = lstatSync(cur, { bigint: true });
  } catch (e) {
    return deny((e as NodeJS.ErrnoException).code === 'ENOENT' || (e as NodeJS.ErrnoException).code === 'ENOTDIR' ? 'PATH_NOT_FOUND' : 'READ_FAILED');
  }
  if (!st) return deny('READ_FAILED');
  let phys: string;
  try { phys = trimSep(realpathSync.native(cur)); } catch { return deny('PATH_NOT_FOUND'); }
  const prefix = root + sep;
  if (!(same(phys, root) || (WIN ? phys.toLowerCase().startsWith(prefix.toLowerCase()) : phys.startsWith(prefix)))) return deny('PATH_ESCAPES_ROOT');
  if (!same(phys, cur)) return deny('PATH_LINK'); // junction, 8.3 short name, reparse point or any alias that resolves elsewhere
  if (want === 'file') {
    if (!st.isFile()) return deny('NOT_A_FILE');
    if (st.nlink > 1n) return deny('PATH_HARDLINK');
  } else if (!st.isDirectory()) return deny('NOT_A_DIRECTORY');
  return { ok: true, value: { kind: want, path: cur, ino: idOf(st) } };
}

export function readProjectFileWhole(node: Node, root: string, segs: readonly string[], maxBytes: number): PrResult<{ bytes: Buffer; ino: string; mtimeMs: number }> {
  let fd: number | undefined;
  try {
    fd = openSync(node.path, 'r');
    const st = fstatSync(fd, { bigint: true });
    if (!st.isFile() || idOf(st) !== node.ino) return deny('FILE_CHANGED_DURING_READ');
    if (st.nlink > 1n) return deny('PATH_HARDLINK');
    if (st.size > BigInt(maxBytes)) return deny('FILE_TOO_LARGE');
    const size = Number(st.size);
    const buf = Buffer.allocUnsafe(size + 1);
    let n = 0;
    for (;;) { const k = readSync(fd, buf, n, buf.length - n, n); if (k === 0) break; n += k; if (n > size) break; }
    if (n !== size) return deny('FILE_CHANGED_DURING_READ'); // grew or shrank while being read
    const st2 = fstatSync(fd, { bigint: true });
    if (st2.size !== st.size || st2.mtimeNs !== st.mtimeNs || idOf(st2) !== node.ino) return deny('FILE_CHANGED_DURING_READ');
    closeSync(fd); fd = undefined;
    // post-read: the same path must still resolve to the same physical object inside the root (detects a directory swapped for a junction mid-read)
    const again = walkProjectPath(root, segs, 'file');
    if (!again.ok) return again.code === 'PATH_NOT_FOUND' ? deny('FILE_CHANGED_DURING_READ') : again;
    if (again.value.ino !== node.ino) return deny('FILE_CHANGED_DURING_READ');
    return { ok: true, value: { bytes: buf.subarray(0, size), ino: node.ino, mtimeMs: Number(st.mtimeNs / 1_000_000n) } };
  } catch (e) {
    const c = (e as NodeJS.ErrnoException).code;
    return deny(c === 'ENOENT' ? 'PATH_NOT_FOUND' : 'READ_FAILED');
  } finally { if (fd !== undefined) { try { closeSync(fd); } catch { /* closed */ } } }
}


export function createProjectReadService(cfg: PrServiceConfig): PrResult<PrService> {
  const now = cfg.now ?? Date.now;
  const first = readSmallFile(cfg.capabilityPath);
  if (!first) return deny('CAPABILITY_INVALID');
  const parsedCap = parseCapability(first);
  if (!parsedCap) return deny('CAPABILITY_INVALID');
  const cap: PrCapability = parsedCap;
  if (cap.auditRequired && !cfg.auditPath) return deny('AUDIT_UNAVAILABLE'); // evidence before disclosure: a capability that demands an audit never runs without one
  if (cfg.expect?.runId !== undefined && cfg.expect.runId !== cap.runId) return deny('CAPABILITY_MISMATCH');
  if (cfg.expect?.projectId !== undefined && cfg.expect.projectId !== cap.projectId) return deny('CAPABILITY_MISMATCH');
  const pinned = sha256(first);
  let requests = 0; let responseBytes = 0; let seq = 0; let proposals = 0;
  let prev = sha256(`genesis:${cap.capabilityId}`);
  // A restarted server continues the SAME hash chain: the last complete record is read back, and a final fragment left by a killed process is cut off (it was never a record).
  if (cfg.auditPath && existsSync(cfg.auditPath)) {
    try {
      if (statSync(cfg.auditPath).size > 4 * 1024 * 1024) return deny('READ_FAILED');
      const text = readFileSync(cfg.auditPath, 'utf8');
      const cut = text.lastIndexOf('\n') + 1;
      if (cut < text.length) truncateSync(cfg.auditPath, Buffer.byteLength(text.slice(0, cut), 'utf8'));
      const lines = text.slice(0, cut).split('\n').filter((l) => l.length > 0);
      if (lines.length > 0) { const last = JSON.parse(lines[lines.length - 1]) as { seq?: unknown }; prev = sha256(lines[lines.length - 1]); seq = Number(last.seq) + 1; if (!Number.isInteger(seq)) return deny('READ_FAILED'); }
    } catch { return deny('READ_FAILED'); }
  }

  const audit = (r: PrAuditRecordInput): boolean => {
    if (!cfg.auditPath) return true;
    const rec = { v: 1, seq, at: new Date(now()).toISOString(), runId: cap.runId, projectId: cap.projectId, capabilityId: cap.capabilityId, ...r, prev };
    const line = JSON.stringify(rec);
    try { appendFileSync(cfg.auditPath, line + '\n', { encoding: 'utf8', flag: 'a' }); } catch { return false; }
    prev = sha256(line); seq += 1; return true;
  };

  /** Per-request authority check. Returns the canonical root on success. */
  function authorize(): PrResult<string> {
    const bytes = readSmallFile(cfg.capabilityPath);
    if (!bytes) return deny('CAPABILITY_REVOKED');
    if (sha256(bytes) !== pinned) return deny('CAPABILITY_REVOKED');
    if (!(now() < Date.parse(cap.expiresAt))) return deny('CAPABILITY_EXPIRED');
    if (now() < Date.parse(cap.issuedAt) - 60_000) return deny('CAPABILITY_INVALID');
    try {
      const st = lstatSync(cap.canonicalRoot);
      if (!st.isDirectory() || st.isSymbolicLink() || !same(trimSep(realpathSync.native(cap.canonicalRoot)), trimSep(cap.canonicalRoot))) return deny('PROJECT_ROOT_INVALID');
    } catch { return deny('PROJECT_ROOT_INVALID'); }
    return { ok: true, value: trimSep(cap.canonicalRoot) };
  }

  const FATAL = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  function textCheck(b: Buffer): 'OK' | 'BINARY_CONTENT' | 'INVALID_ENCODING' {
    for (let i = 0; i < b.length; i += 1) { const c = b[i]; if (c === 0 || (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0c && c !== 0x0d)) return 'BINARY_CONTENT'; }
    try { FATAL.decode(b); return 'OK'; } catch { return 'INVALID_ENCODING'; }
  }
  const isCont = (b: number): boolean => (b & 0xc0) === 0x80;
  const prov = (): Record<string, unknown> => ({ protocol: PR_PROTOCOL, projectId: cap.projectId, runId: cap.runId, capabilityId: cap.capabilityId, observedAt: new Date(now()).toISOString() });

  function ownKeys(a: unknown, allowed: readonly string[], required: readonly string[]): a is Record<string, unknown> {
    if (a === null || typeof a !== 'object' || Array.isArray(a)) return false;
    const proto = Object.getPrototypeOf(a);
    if (proto !== Object.prototype && proto !== null) return false;
    const ks = Object.keys(a);
    return ks.every((k) => allowed.includes(k)) && required.every((k) => ks.includes(k));
  }
  const intIn = (v: unknown, lo: number, hi: number): v is number => typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;

  function run(tool: string, args: unknown, root: string): { r: PrResult<Record<string, unknown>>; meta: Partial<PrAuditRecordInput> } {
    const meta: Partial<PrAuditRecordInput> = {};
    const L = cap.limits;
    if (tool === 'list_project_entries') {
      if (!ownKeys(args, ['path', 'limit'], [])) return { r: deny('ARGUMENTS_INVALID'), meta };
      if (args.path !== undefined && typeof args.path !== 'string') return { r: deny('ARGUMENTS_INVALID'), meta };
      if (args.limit !== undefined && !intIn(args.limit, 1, Math.min(L.maxListEntries, PR_LIMITS.maxListEntries))) return { r: deny('ARGUMENTS_INVALID'), meta };
      const rel = (args.path as string | undefined) ?? '.';
      meta.pathSha256 = sha256(rel); meta.pathDisplay = displayPath(rel);
      const segs = validateRelativePath(rel, { allowRoot: true });
      if (!segs.ok) return { r: segs, meta };
      const dir = walkProjectPath(root, segs.value, 'directory');
      if (!dir.ok) return { r: dir, meta };
      const limit = (args.limit as number | undefined) ?? Math.min(PR_LIMITS.defaultListEntries, L.maxListEntries);
      const found: Array<{ name: string; kind: 'file' | 'directory'; sizeBytes: number | null }> = [];
      let omitted = 0; let scanned = 0; let more = false;
      let d;
      try { d = opendirSync(dir.value.path); } catch { return { r: deny('READ_FAILED'), meta }; }
      try {
        for (;;) {
          const ent = d.readSync();
          if (!ent) break;
          scanned += 1;
          if (scanned > PR_LIMITS.listScanCap) { more = true; break; }
          const name = ent.name;
          if (BAD_CHARS.test(name) || policyDeniesName(name) || WILDCARD.test(name) || /[. ]$/.test(name) || DEVICE_RE.test(name.split('.')[0].trimEnd())) { omitted += 1; continue; }
          let st;
          try { st = lstatSync(join(dir.value.path, name), { bigint: true }); } catch { omitted += 1; continue; }
          if (st.isSymbolicLink() || !(st.isFile() || st.isDirectory())) { omitted += 1; continue; }
          if (st.isDirectory()) { try { lstatSync(join(dir.value.path, name, '.git')); omitted += 1; continue; } catch { /* not a nested repository */ } }
          if (st.isFile() && st.nlink > 1n) { omitted += 1; continue; }
          found.push({ name, kind: st.isDirectory() ? 'directory' : 'file', sizeBytes: st.isFile() ? Number(st.size) : null });
        }
      } finally { try { d.closeSync(); } catch { /* closed */ } }
      found.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      const truncated = more || found.length > limit;
      return { r: { ok: true, value: { provenance: prov(), path: segs.value.length === 0 ? '.' : segs.value.join('/'), entries: found.slice(0, limit), truncated, omittedByPolicy: omitted } }, meta };
    }
    if (tool === 'read_project_text') {
      if (!ownKeys(args, ['path', 'offset', 'max_bytes'], ['path'])) return { r: deny('ARGUMENTS_INVALID'), meta };
      if (typeof args.path !== 'string') return { r: deny('ARGUMENTS_INVALID'), meta };
      if (args.offset !== undefined && !intIn(args.offset, 0, PR_LIMITS.maxFileBytes)) return { r: deny('ARGUMENTS_INVALID'), meta };
      if (args.max_bytes !== undefined && !intIn(args.max_bytes, 1, Math.min(L.maxReadBytes, PR_LIMITS.maxReadBytes))) return { r: deny('ARGUMENTS_INVALID'), meta };
      meta.pathSha256 = sha256(args.path); meta.pathDisplay = displayPath(args.path);
      const segs = validateRelativePath(args.path, { allowRoot: false });
      if (!segs.ok) return { r: segs, meta };
      const node = walkProjectPath(root, segs.value, 'file');
      if (!node.ok) return { r: node, meta };
      const whole = readProjectFileWhole(node.value, root, segs.value, Math.min(L.maxFileBytes, PR_LIMITS.maxFileBytes));
      if (!whole.ok) return { r: whole, meta };
      const bytes = whole.value.bytes;
      const tc = textCheck(bytes);
      if (tc !== 'OK') return { r: deny(tc), meta };
      const offset = (args.offset as number | undefined) ?? 0;
      if (offset > bytes.length || (offset < bytes.length && isCont(bytes[offset]))) return { r: deny('OFFSET_INVALID'), meta };
      let end = Math.min(bytes.length, offset + ((args.max_bytes as number | undefined) ?? Math.min(PR_LIMITS.defaultReadBytes, L.maxReadBytes)));
      while (end < bytes.length && end > offset && isCont(bytes[end])) end -= 1;
      if (end === offset && offset < bytes.length) return { r: deny('OFFSET_INVALID'), meta };
      const slice = bytes.subarray(offset, end);
      const fileSha = sha256(bytes); const sliceSha = sha256(slice);
      meta.fileSha256 = fileSha; meta.returnedSha256 = sliceSha; meta.returnedBytes = slice.length; meta.offset = offset;
      return { r: { ok: true, value: {
        provenance: prov(), path: segs.value.join('/'), encoding: 'utf-8', offset, returnedBytes: slice.length, nextOffset: end < bytes.length ? end : null, fileSizeBytes: bytes.length,
        fileSha256: fileSha, returnedSha256: sliceSha, fileIdentity: whole.value.ino, truncated: end < bytes.length, text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(slice),
      } }, meta };
    }
    if (tool === 'get_project_file_metadata') {
      if (!ownKeys(args, ['path'], ['path']) || typeof args.path !== 'string') return { r: deny('ARGUMENTS_INVALID'), meta };
      meta.pathSha256 = sha256(args.path); meta.pathDisplay = displayPath(args.path);
      const segs = validateRelativePath(args.path, { allowRoot: false });
      if (!segs.ok) return { r: segs, meta };
      const node = walkProjectPath(root, segs.value, 'file');
      if (!node.ok) return { r: node, meta };
      const whole = readProjectFileWhole(node.value, root, segs.value, Math.min(L.maxFileBytes, PR_LIMITS.maxFileBytes));
      if (!whole.ok) return { r: whole, meta };
      const fileSha = sha256(whole.value.bytes);
      meta.fileSha256 = fileSha;
      return { r: { ok: true, value: {
        provenance: prov(), path: segs.value.join('/'), sizeBytes: whole.value.bytes.length, sha256: fileSha, fileIdentity: whole.value.ino,
        modifiedAt: new Date(whole.value.mtimeMs).toISOString(), looksLikeText: textCheck(whole.value.bytes) === 'OK',
      } }, meta };
    }
    if (tool === PR_PROPOSE_TOOL) {
      const pc = cfg.propose;
      if (!pc) return { r: deny('TOOL_UNKNOWN'), meta };
      meta.pathDisplay = 'proposal';
      if (proposals >= PR_MAX_PROPOSALS_PER_CAPABILITY) return { r: deny('PROPOSAL_BUDGET_EXHAUSTED'), meta };
      const v = pc.validate(args, root);
      if (!v.ok) return { r: { ok: false, code: v.code, message: v.message }, meta };
      meta.returnedSha256 = v.digest; meta.returnedBytes = Buffer.byteLength(v.canonicalJson, 'utf8');
      const envelope = JSON.stringify({ schema: 'my-centcom.proposal-envelope/1', capabilityId: cap.capabilityId, runId: cap.runId, projectId: cap.projectId, digest: v.digest, canonicalJson: v.canonicalJson, submittedAt: new Date(now()).toISOString() });
      const rec = pc.record(cap.capabilityId + '.' + v.digest.slice(0, 16) + '.proposal.json', envelope);
      if (rec !== 'OK') return { r: deny(rec === 'EXISTS' ? 'PROPOSAL_DUPLICATE' : 'PROPOSAL_WRITE_FAILED'), meta };
      proposals += 1;
      return { r: { ok: true, value: { provenance: prov(), accepted: true, digest: v.digest, effect: v.effect, notice: 'Recorded. The project has NOT been modified. A person must review and approve this exact proposal before anything is applied.' } }, meta };
    }
    return { r: deny('TOOL_UNKNOWN'), meta };
  }

  if (!audit({ event: 'SERVER_START' })) return deny('READ_FAILED');

  return {
    ok: true,
    value: Object.freeze({
      capabilityId: cap.capabilityId,
      tools: Object.freeze([...cap.tools]),
      call(tool: string, args: unknown): PrResult<Record<string, unknown>> {
        let outcome: PrResult<Record<string, unknown>>;
        let meta: Partial<PrAuditRecordInput> = {};
        try {
          requests += 1;
          if (typeof tool !== 'string' || !PR_CAPABILITY_TOOLS.includes(tool)) outcome = deny('TOOL_UNKNOWN');
          else if (requests > Math.min(cap.limits.maxRequests, PR_LIMITS.maxRequests)) outcome = deny('REQUEST_BUDGET_EXHAUSTED');
          else {
            const a = authorize();
            if (!a.ok) outcome = a;
            else if (!(cap.tools as readonly string[]).includes(tool)) outcome = deny('TOOL_UNKNOWN');
            else {
              const x = run(tool, args, a.value);
              outcome = x.r; meta = x.meta;
              // SW-075: authorization is re-checked AFTER the read and BEFORE anything is returned. A capability revoked or expired while the read was in flight yields NO content
              // (the audit records a DENIED call, never an ALLOWED one). Revocation is therefore not only 'at the next request': it also cancels the response of a request that has not yet completed.
              if (outcome.ok) { const still = authorize(); if (!still.ok) { outcome = still; meta = { pathSha256: meta.pathSha256, pathDisplay: meta.pathDisplay }; } }
              if (outcome.ok) {
                const size = Buffer.byteLength(JSON.stringify(outcome.value), 'utf8');
                if (responseBytes + size > Math.min(cap.limits.maxTotalResponseBytes, PR_LIMITS.maxTotalResponseBytes)) { outcome = deny('RESPONSE_BUDGET_EXHAUSTED'); meta = { pathSha256: meta.pathSha256, pathDisplay: meta.pathDisplay }; }
                else responseBytes += size;
              }
            }
          }
        } catch { outcome = deny('READ_FAILED'); }
        // Evidence BEFORE disclosure: if the record cannot be written, nothing is returned.
        const wrote = audit({ event: 'TOOL_CALL', tool: typeof tool === 'string' ? tool.slice(0, 64) : 'INVALID', decision: outcome.ok ? 'ALLOWED' : 'DENIED', ...(outcome.ok ? {} : { code: outcome.code }), ...meta });
        return wrote ? outcome : deny('READ_FAILED');
      },
      stop(): void { audit({ event: 'SERVER_STOP' }); },
    }),
  };
}

/**
 * Independent verification of an audit log (daemon or test side). Chain integrity is recomputed from the text; allowed reads are matched to ground truth computed WITHOUT the
 * model; "the token came from a tool result" is proven only when an ALLOWED read of the expected path returned a slice whose digest equals the digest of that range of the
 * independently known file bytes and the token lies inside that range, and the token was never in the prompt. The answer text alone proves nothing.
 */
export function assessProjectReadAudit(i: {
  auditText: string; capabilityId: string; groundTruth?: { relativePath: string; fileBytes: Uint8Array; token: string }; promptText?: string; answerText?: string;
}): { chainIntact: boolean; records: number; allowedReads: number; refusals: number; refusalCodes: string[]; verifiedRead: boolean; tokenInToolResult: boolean; tokenInPrompt: boolean;
  verdict: 'TOOL_PROVEN' | 'NOT_PROVEN_NO_TOOL_READ' | 'NOT_PROVEN_AUDIT_UNTRUSTED' | 'NOT_PROVEN_TOKEN_IN_PROMPT' | 'NOT_PROVEN_DIGEST_MISMATCH' } {
  const terminated = i.auditText.slice(0, i.auditText.lastIndexOf('\n') + 1); // an unterminated final fragment (killed mid-append) was never a record
  const lines = terminated.split('\n').filter((l) => l.length > 0);
  let prev = sha256(`genesis:${i.capabilityId}`); let intact = true; let n = 0;
  const recs: Array<Record<string, unknown>> = [];
  for (const line of lines) {
    let r: Record<string, unknown>;
    try { r = JSON.parse(line) as Record<string, unknown>; } catch { intact = false; break; }
    if (r.prev !== prev || r.seq !== n || r.capabilityId !== i.capabilityId || r.v !== 1) { intact = false; break; }
    prev = sha256(line); n += 1; recs.push(r);
  }
  const calls = recs.filter((r) => r.event === 'TOOL_CALL');
  const refusals = calls.filter((r) => r.decision === 'DENIED');
  const out = { chainIntact: intact, records: recs.length, allowedReads: 0, refusals: refusals.length, refusalCodes: [...new Set(refusals.map((r) => String(r.code)))].sort(), verifiedRead: false, tokenInToolResult: false,
    tokenInPrompt: i.groundTruth !== undefined && typeof i.promptText === 'string' ? i.promptText.includes(i.groundTruth.token) : false };
  const reads = calls.filter((r) => r.tool === 'read_project_text' && r.decision === 'ALLOWED');
  out.allowedReads = reads.length;
  if (!intact) return { ...out, verdict: 'NOT_PROVEN_AUDIT_UNTRUSTED' };
  if (!i.groundTruth) return { ...out, verdict: reads.length > 0 ? 'TOOL_PROVEN' : 'NOT_PROVEN_NO_TOOL_READ' };
  const gt = i.groundTruth; const whole = Buffer.from(gt.fileBytes); const pSha = sha256(gt.relativePath); const fSha = sha256(whole);
  const tokenAt = whole.indexOf(Buffer.from(gt.token, 'utf8'));
  let sawPath = false; let mismatch = false;
  for (const r of reads) {
    if (r.pathSha256 !== pSha) continue;
    sawPath = true;
    if (r.fileSha256 !== fSha) { mismatch = true; continue; }
    const off = Number(r.offset); const len = Number(r.returnedBytes);
    if (!Number.isInteger(off) || !Number.isInteger(len) || sha256(whole.subarray(off, off + len)) !== r.returnedSha256) { mismatch = true; continue; }
    out.verifiedRead = true;
    if (tokenAt >= off && tokenAt + Buffer.byteLength(gt.token) <= off + len) out.tokenInToolResult = true;
  }
  if (out.tokenInPrompt) return { ...out, verdict: 'NOT_PROVEN_TOKEN_IN_PROMPT' };
  if (!sawPath) return { ...out, verdict: 'NOT_PROVEN_NO_TOOL_READ' };
  if (!out.tokenInToolResult) return { ...out, verdict: mismatch ? 'NOT_PROVEN_DIGEST_MISMATCH' : 'NOT_PROVEN_NO_TOOL_READ' };
  return { ...out, verdict: 'TOOL_PROVEN' };
}
