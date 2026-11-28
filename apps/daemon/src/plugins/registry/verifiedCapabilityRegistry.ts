import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { lstatSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, normalize, sep } from 'node:path';
import { PluginManifestV1Schema, type PluginManifestV1 } from '@my-centcom/contracts';

/**
 * C04 nonexecuting plugin registration, executable identity pinning and capability DECLARATION catalog (B03-B).
 *
 * This module never starts a process, imports no process, worker, database, HTTP or authorization module, and
 * grants nothing. It records facts and keeps them apart:
 *
 *   REGISTERED          the manifest was parsed strictly and stored in this process-local catalog.
 *   IDENTITY_PINNED     the exact local executable FILE (canonical path, SHA-256 of its bytes, file id and size)
 *                       and the manifest FINGERPRINT were recorded. This says nothing about behavior or safety.
 *   CAPABILITIES_DECLARED  the manifest advertises operations / driver capabilities. Not empirical.
 *   CAPABILITIES_VERIFIED  needs a behavioral probe of the installed CLI. UNREACHABLE here: always false.
 *   ENABLED / AUTHORIZED   separate C03/C05 decisions. UNREACHABLE here: always false / never granted.
 *
 * The executable path comes ONLY from the trusted in-process caller (never from the manifest, HTTP or a browser).
 * The manifest `state` field is never a trust input: anything other than 'registered' is refused. There is no
 * unregister or replace operation; a changed manifest or executable under a registered id fails closed.
 * Revalidation re-reads the file and re-hashes it; a previous success is never treated as a standing permission.
 * The gap between a successful check and a later process start is TOCTOU_NOT_VERIFIED and belongs to the future
 * launcher. Windows-injected child environment variables and all filesystem containment belong to C06 and the
 * future OS containment gate; this module cannot claim to address them.
 */

export type RegistryErrorCode =
  | 'REGISTER_INPUT_INVALID'
  | 'MANIFEST_TOO_LARGE'
  | 'MANIFEST_INVALID'
  | 'MANIFEST_UNKNOWN_FIELD'
  | 'MANIFEST_TRUST_PROMOTION'
  | 'MANIFEST_UNSAFE_POLICY'
  | 'MANIFEST_DUPLICATE_OPERATION'
  | 'EXECUTABLE_PATH_INVALID'
  | 'EXECUTABLE_TOO_LARGE'
  | 'EXECUTABLE_UNSTABLE'
  | 'EXECUTABLE_POLICY_MISMATCH'
  | 'PLUGIN_CONFLICT'
  | 'EXECUTABLE_CONFLICT'
  | 'REGISTRY_FULL'
  | 'OPTIONS_INVALID';

/** Sanitized: a fixed code only, never a path, manifest text, digest or file content. */
export class CapabilityRegistryError extends Error {
  constructor(public readonly code: RegistryErrorCode) {
    super(code);
    this.name = 'CapabilityRegistryError';
  }
}

export type RevalidationReason =
  | 'UNKNOWN_PLUGIN'
  | 'UNKNOWN_OPERATION'
  | 'EXECUTABLE_MISSING'
  | 'EXECUTABLE_CHANGED'
  | 'CODE_INPUT_MISSING'
  | 'CODE_INPUT_CHANGED'
  | 'MANIFEST_CHANGED'
  | 'INPUT_INVALID';

export interface DeclaredOperationSummary {
  readonly inputSchemaDigest: string;
  readonly operationId: string;
  readonly name: string;
  readonly effectClass: 'read' | 'write_project' | 'external_network' | 'destructive';
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly projectCwdRequired: boolean;
  readonly declaredExecutable: string;
  readonly argumentCount: number;
  /** SW-051: frozen copy of the manifest's fixed argument-vector template (part of the pinned fingerprint). Data only; never executed here. */
  readonly argvTemplate: readonly string[];
  /** SW-052: the operation's declared input transport (inside the pinned fingerprint), or null = V1 behaviour (stdin ignored). */
  readonly inputTransport: Readonly<{ kind: 'stdin_utf8'; maxBytes: number }> | null;
  /** Declared by the manifest only. */
  readonly declared: true;
  /** Never true in C04: no behavioral probe exists here. */
  readonly verified: false;
}

export interface PluginTrustStatus {
  readonly state: 'registered';
  readonly identityPinned: true;
  readonly capabilitiesDeclared: boolean;
  readonly capabilitiesVerified: false;
  readonly capabilityProbe: 'NOT_PERFORMED';
  readonly selection: 'DISABLED';
  readonly authorization: 'UNAUTHORIZED';
  readonly execution: 'NOT_AVAILABLE_IN_C04';
  readonly spawnRace: 'TOCTOU_NOT_VERIFIED';
  readonly osContainment: 'NOT_VERIFIED';
}

export interface PinnedExecutableIdentity {
  readonly canonicalPath: string;
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly fileId: string;
  readonly pinnedAt: string;
}

/** SW-052: identity of one code-bearing input (for example the script an interpreter executes), supplied by trusted composition only. */
export interface PinnedCodeInput {
  readonly canonicalPath: string;
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly fileId: string;
}

export interface PinnedPluginRecord {
  readonly pluginId: string;
  readonly kind: 'command' | 'agent';
  readonly name: string;
  readonly version: string;
  readonly description: string;
  /** SHA-256 over the documented canonical encoding of the validated manifest (see fingerprintManifest). */
  readonly manifestFingerprint: string;
  readonly executable: PinnedExecutableIdentity;
  /** SW-052: pinned code-bearing inputs, sorted by canonical path (empty when none were supplied). */
  readonly codeInputs: readonly PinnedCodeInput[];
  /** SW-052: SHA-256 over the canonical encoding of codeInputs, or null when there are none. */
  readonly codeInputsSha256: string | null;
  /** Declaration order of the manifest. */
  readonly operations: readonly DeclaredOperationSummary[];
  /** Declared only; null when the manifest declared none. */
  readonly declaredDriverCapabilities: Readonly<{ supportsSession: boolean; supportsApproval: boolean; supportsResume: boolean; supportsStreaming: boolean }> | null;
  readonly status: PluginTrustStatus;
}

export type RevalidationResult =
  | { readonly ok: true; readonly record: PinnedPluginRecord }
  | { readonly ok: false; readonly reason: RevalidationReason };

export type OperationInspection =
  | { readonly ok: true; readonly record: PinnedPluginRecord; readonly operation: DeclaredOperationSummary }
  | { readonly ok: false; readonly reason: RevalidationReason };

export interface RegisterInput {
  /** Bounded plain UTF-8 JSON text (or its bytes). */
  readonly manifestJson: string | Uint8Array;
  /** Absolute path of the installed executable, supplied by trusted local composition only. */
  readonly executablePath: string;
  /** SW-052: optional absolute paths of code-bearing files the operation executes through the interpreter (at most 8). Trusted composition only. */
  readonly codeInputPaths?: readonly string[];
}

export interface VerifiedCapabilityRegistry {
  register(input: RegisterInput): Promise<PinnedPluginRecord>;
  list(): readonly PinnedPluginRecord[];
  get(pluginId: string): PinnedPluginRecord | undefined;
  /** Re-reads and re-hashes the executable; optionally re-checks the current manifest source against the pinned fingerprint. */
  revalidate(pluginId: string, options?: { currentManifestJson?: string | Uint8Array }): Promise<RevalidationResult>;
  /** revalidate() plus an exact operation lookup. Returns a frozen snapshot, never a permission to run. */
  inspectOperation(pluginId: string, operationId: string, options?: { currentManifestJson?: string | Uint8Array }): Promise<OperationInspection>;
}

export const MAX_MANIFEST_BYTES = 262144;
export const MAX_EXECUTABLE_BYTES = 1024 * 1024 * 1024;
const MAX_PLUGINS = 256;
const MAX_OPERATIONS = 64;
const MAX_JSON_DEPTH = 12;
const MAX_JSON_NODES = 8000;
const MAX_PATH_CHARS = 1024;
const MAX_TIMEOUT_MS = 86_400_000;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const WIN = process.platform === 'win32';

const fail = (code: RegistryErrorCode): never => {
  throw new CapabilityRegistryError(code);
};
const sameFs = (a: string, b: string): boolean => (WIN ? a.toLowerCase() === b.toLowerCase() : a === b);
const trimSep = (p: string): string => (p.length > 3 ? p.replace(new RegExp(`\\${sep}+$`), '') : p);

const STATUS: PluginTrustStatus = Object.freeze({
  state: 'registered',
  identityPinned: true,
  capabilitiesDeclared: false,
  capabilitiesVerified: false,
  capabilityProbe: 'NOT_PERFORMED',
  selection: 'DISABLED',
  authorization: 'UNAUTHORIZED',
  execution: 'NOT_AVAILABLE_IN_C04',
  spawnRace: 'TOCTOU_NOT_VERIFIED',
  osContainment: 'NOT_VERIFIED',
});

// ---------------------------------------------------------------------------------------------------------------
// Strict JSON: rejects duplicate keys, prototype-pollution keys, controls, lone surrogates, excess depth and size.

function parseStrictJson(text: string): unknown {
  let i = 0;
  let nodes = 0;
  const bad = (): never => fail('MANIFEST_INVALID');
  const ws = (): void => { while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i += 1; };
  const str = (): string => {
    if (text[i] !== '"') return bad();
    i += 1;
    let out = '';
    for (;;) {
      if (i >= text.length) return bad();
      const c = text[i];
      if (c === '"') { i += 1; break; }
      if (c < ' ') return bad(); // raw control characters are not valid JSON
      if (c === '\\') {
        const e = text[i + 1];
        i += 2;
        if (e === '"' || e === '\\' || e === '/') out += e;
        else if (e === 'b') out += '\b';
        else if (e === 'f') out += '\f';
        else if (e === 'n') out += '\n';
        else if (e === 'r') out += '\r';
        else if (e === 't') out += '\t';
        else if (e === 'u') {
          const hex = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return bad();
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else return bad();
      } else { out += c; i += 1; }
    }
    if (LONE_SURROGATE.test(out)) return bad();
    return out;
  };
  const value = (depth: number): unknown => {
    nodes += 1;
    if (depth > MAX_JSON_DEPTH || nodes > MAX_JSON_NODES) return bad();
    ws();
    const c = text[i];
    if (c === '{') {
      i += 1;
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      ws();
      if (text[i] === '}') { i += 1; return obj; }
      for (;;) {
        ws();
        const key = str();
        if (FORBIDDEN_KEYS.has(key)) return fail('MANIFEST_UNKNOWN_FIELD');
        if (seen.has(key)) return fail('MANIFEST_DUPLICATE_OPERATION');
        seen.add(key);
        ws();
        if (text[i] !== ':') return bad();
        i += 1;
        obj[key] = value(depth + 1);
        ws();
        if (text[i] === ',') { i += 1; continue; }
        if (text[i] === '}') { i += 1; return obj; }
        return bad();
      }
    }
    if (c === '[') {
      i += 1;
      const arr: unknown[] = [];
      ws();
      if (text[i] === ']') { i += 1; return arr; }
      for (;;) {
        arr.push(value(depth + 1));
        ws();
        if (text[i] === ',') { i += 1; continue; }
        if (text[i] === ']') { i += 1; return arr; }
        return bad();
      }
    }
    if (c === '"') return str();
    if (text.startsWith('true', i)) { i += 4; return true; }
    if (text.startsWith('false', i)) { i += 5; return false; }
    if (text.startsWith('null', i)) { i += 4; return null; }
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i, i + 64));
    if (!m) return bad();
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isFinite(n)) return bad();
    return n;
  };
  const result = value(0);
  ws();
  if (i !== text.length) return bad();
  return result;
}

function manifestText(input: unknown, max: number): string {
  let bytes: Buffer;
  if (typeof input === 'string') {
    if (LONE_SURROGATE.test(input)) return fail('MANIFEST_INVALID');
    bytes = Buffer.from(input, 'utf8');
  } else if (input instanceof Uint8Array) {
    bytes = Buffer.from(input); // copy: later mutation of the caller's buffer cannot reach the catalog
  } else return fail('REGISTER_INPUT_INVALID');
  if (bytes.length > max) return fail('MANIFEST_TOO_LARGE');
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return fail('MANIFEST_INVALID');
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return fail('MANIFEST_INVALID');
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function assertKeys(o: Record<string, unknown>, allowed: readonly string[]): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail('MANIFEST_UNKNOWN_FIELD');
}

const TOP = ['schemaVersion', 'id', 'kind', 'name', 'version', 'description', 'state', 'operations', 'capabilities'];
const OP = ['id', 'name', 'description', 'effectClass', 'inputSchema', 'outputSchema', 'executablePolicy', 'timeoutMs', 'outputBounds', 'projectCwdRequired', 'inputTransport'];
const INPUT_TRANSPORT = ['kind', 'maxBytes'];
const POLICY = ['executable', 'args', 'allowShell', 'windowsHide', 'stdio'];
const BOUNDS = ['maxOutputBytes', 'maxLineCount'];
const CAPS = ['supportsSession', 'supportsApproval', 'supportsResume', 'supportsStreaming'];

/** Local strictness the shared (non-strict, key-stripping) schema does not give: unknown fields, trust promotion, unsafe policy. */
function strictPrecheck(raw: unknown): void {
  if (!isObj(raw)) return fail('MANIFEST_INVALID');
  assertKeys(raw, TOP);
  if (raw.state !== 'registered') {
    if (raw.state === 'verified' || raw.state === 'enabled' || raw.state === 'authorized') return fail('MANIFEST_TRUST_PROMOTION');
    return fail('MANIFEST_INVALID');
  }
  if (isObj(raw.capabilities)) assertKeys(raw.capabilities, CAPS);
  if (!isObj(raw.operations)) return fail('MANIFEST_INVALID');
  const keys = Object.keys(raw.operations);
  if (keys.length === 0 || keys.length > MAX_OPERATIONS) return fail('MANIFEST_INVALID');
  for (const k of keys) {
    const op = raw.operations[k];
    if (!isObj(op)) return fail('MANIFEST_INVALID');
    assertKeys(op, OP);
    if (op.id !== k) return fail('MANIFEST_DUPLICATE_OPERATION'); // key and declared id must be the one identity
    if (isObj(op.outputBounds)) assertKeys(op.outputBounds, BOUNDS);
    if (op.inputTransport !== undefined) {
      if (!isObj(op.inputTransport)) return fail('MANIFEST_INVALID');
      assertKeys(op.inputTransport, INPUT_TRANSPORT);
    }
    if (isObj(op.executablePolicy)) {
      assertKeys(op.executablePolicy, POLICY);
      if (op.executablePolicy.allowShell !== false || op.executablePolicy.windowsHide !== true) return fail('MANIFEST_UNSAFE_POLICY');
    }
  }
}

function canonicalJson(v: unknown): string {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']';
  const o = v as Record<string, unknown>;
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonicalJson(o[k])).join(',') + '}';
}

/**
 * Manifest fingerprint = SHA-256 (hex) of the UTF-8 bytes of
 *   "my-centcom/c04/manifest-fingerprint/v1\n" + canonicalJson(parsedManifest)
 * where canonicalJson writes object keys in code-unit sorted order with no whitespace. The input is the strictly
 * parsed manifest (duplicate keys, prototype keys and unknown fields already refused), so JSON key order and
 * whitespace in the source text do not change the fingerprint, and every semantic field does.
 */
export function fingerprintManifest(parsed: unknown): string {
  return createHash('sha256').update('my-centcom/c04/manifest-fingerprint/v1\n' + canonicalJson(parsed), 'utf8').digest('hex');
}

function deepFreeze<T>(v: T): T {
  if (typeof v === 'object' && v !== null && !Object.isFrozen(v)) {
    Object.freeze(v);
    for (const k of Object.keys(v as Record<string, unknown>)) deepFreeze((v as Record<string, unknown>)[k]);
  }
  return v;
}

// ---------------------------------------------------------------------------------------------------------------
// Executable identity.

function cleanPath(p: unknown): string {
  if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PATH_CHARS || CONTROL.test(p) || LONE_SURROGATE.test(p)) return fail('EXECUTABLE_PATH_INVALID');
  if (!isAbsolute(p)) return fail('EXECUTABLE_PATH_INVALID');
  if (WIN && !/^[A-Za-z]:[\\/]/.test(p)) return fail('EXECUTABLE_PATH_INVALID'); // no UNC, device or drive-relative forms
  const parts = p.split(/[\\/]+/);
  if (parts.includes('..') || parts.includes('.')) return fail('EXECUTABLE_PATH_INVALID');
  return p;
}

/** Existing regular file, not a link, junction or alias: realpath equals the normalized input. Returns the canonical path. */
function canonicalFile(p: unknown): string {
  const s = cleanPath(p);
  try {
    const st = lstatSync(s);
    if (st.isSymbolicLink() || !st.isFile()) return fail('EXECUTABLE_PATH_INVALID');
    const real = trimSep(realpathSync.native(s));
    if (!sameFs(real, trimSep(normalize(s)))) return fail('EXECUTABLE_PATH_INVALID');
    return real;
  } catch (e) {
    if (e instanceof CapabilityRegistryError) throw e;
    return fail('EXECUTABLE_PATH_INVALID');
  }
}

interface FileFacts { sha256: string; size: bigint; fileId: string }

/** Streams the bytes through SHA-256 on one file handle and checks the file did not change or get swapped while reading. */
async function hashExecutable(canonical: string, maxBytes: number): Promise<FileFacts> {
  const fh = await open(canonical, 'r');
  try {
    const before = await fh.stat({ bigint: true });
    if (!before.isFile()) return fail('EXECUTABLE_PATH_INVALID');
    if (before.size > BigInt(maxBytes)) return fail('EXECUTABLE_TOO_LARGE');
    const hash = createHash('sha256');
    const buf = Buffer.allocUnsafe(1 << 20);
    let total = 0n;
    for (;;) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      total += BigInt(bytesRead);
      if (total > BigInt(maxBytes)) return fail('EXECUTABLE_TOO_LARGE');
      hash.update(buf.subarray(0, bytesRead));
    }
    const after = await fh.stat({ bigint: true });
    if (total !== before.size || after.size !== before.size || after.ino !== before.ino || after.dev !== before.dev || after.mtimeNs !== before.mtimeNs) return fail('EXECUTABLE_UNSTABLE');
    const atPath = lstatSync(canonical, { bigint: true });
    if (atPath.ino !== before.ino || atPath.dev !== before.dev) return fail('EXECUTABLE_UNSTABLE'); // the path now names a different file
    return { sha256: hash.digest('hex'), size: before.size, fileId: `${before.dev}:${before.ino}` };
  } finally {
    await fh.close();
  }
}

const MAX_CODE_INPUTS = 8;

/** Canonical encoding hashed into codeInputsSha256: sorted by path, one line per input. Never includes content. */
function codeInputsDigest(list: readonly PinnedCodeInput[]): string | null {
  if (list.length === 0) return null;
  const body = list.map((c) => c.canonicalPath.toLowerCase() + '\t' + c.sha256 + '\t' + c.sizeBytes + '\t' + c.fileId + '\n').join('');
  return createHash('sha256').update('my-centcom/c04/code-inputs/v1\n' + body, 'utf8').digest('hex');
}

/** A per-operation declared executable must name THIS file: its exact canonical path, or its bare file name. Never searched on PATH. */
function reconcileDeclaredExecutable(declared: string, canonical: string): void {
  if (CONTROL.test(declared) || LONE_SURROGATE.test(declared)) return fail('EXECUTABLE_POLICY_MISMATCH');
  if (/[\\/]/.test(declared) || /^[A-Za-z]:/.test(declared)) {
    let p: string;
    try { p = cleanPath(declared); } catch { return fail('EXECUTABLE_POLICY_MISMATCH'); }
    if (!sameFs(trimSep(normalize(p)), canonical)) return fail('EXECUTABLE_POLICY_MISMATCH');
    return;
  }
  if (!sameFs(declared, basename(canonical))) return fail('EXECUTABLE_POLICY_MISMATCH');
}

// ---------------------------------------------------------------------------------------------------------------

interface ParsedManifest { manifest: PluginManifestV1; fingerprint: string }

function parseManifest(input: unknown, maxBytes: number): ParsedManifest {
  const text = manifestText(input, maxBytes);
  const raw = parseStrictJson(text);
  strictPrecheck(raw);
  const parsed = PluginManifestV1Schema.safeParse(raw);
  if (!parsed.success) return fail('MANIFEST_INVALID');
  const m = parsed.data;
  if (!ID_PATTERN.test(m.id)) return fail('MANIFEST_INVALID');
  for (const [key, op] of Object.entries(m.operations)) {
    if (!ID_PATTERN.test(key) || op.timeoutMs > MAX_TIMEOUT_MS) return fail('MANIFEST_INVALID');
    for (const a of op.executablePolicy.args) if (CONTROL.test(a) || LONE_SURROGATE.test(a)) return fail('MANIFEST_UNSAFE_POLICY');
  }
  if (m.kind === 'command' && m.capabilities !== undefined) return fail('MANIFEST_INVALID'); // driver capabilities are an agent concept
  return { manifest: m, fingerprint: fingerprintManifest(raw) };
}

function summarize(m: PluginManifestV1): DeclaredOperationSummary[] {
  return Object.entries(m.operations).map(([key, op]) => ({
    inputSchemaDigest: createHash('sha256').update(canonicalJson(op.inputSchema)).digest('hex'),
    operationId: key,
    name: op.name,
    effectClass: op.effectClass,
    timeoutMs: op.timeoutMs,
    maxOutputBytes: op.outputBounds.maxOutputBytes,
    projectCwdRequired: op.projectCwdRequired,
    declaredExecutable: op.executablePolicy.executable,
    argumentCount: op.executablePolicy.args.length,
    argvTemplate: [...op.executablePolicy.args],
    inputTransport: op.inputTransport ? { kind: op.inputTransport.kind, maxBytes: op.inputTransport.maxBytes } : null,
    declared: true as const,
    verified: false as const,
  }));
}

export function createVerifiedCapabilityRegistry(options: {
  maxManifestBytes?: number;
  maxExecutableBytes?: number;
  now?: () => number;
} = {}): VerifiedCapabilityRegistry {
  if (options === null || typeof options !== 'object') fail('OPTIONS_INVALID');
  const smaller = (v: unknown, cap: number): number => {
    if (v === undefined) return cap;
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 1 || v > cap) return fail('OPTIONS_INVALID');
    return v;
  };
  const maxManifest = smaller(options.maxManifestBytes, MAX_MANIFEST_BYTES);
  const maxExe = smaller(options.maxExecutableBytes, MAX_EXECUTABLE_BYTES);
  const now = options.now ?? Date.now;

  const records = new Map<string, PinnedPluginRecord>();
  let chain: Promise<unknown> = Promise.resolve();
  const serialized = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = chain.then(fn, fn);
    chain = next.catch(() => undefined);
    return next;
  };

  async function registerNow(input: RegisterInput): Promise<PinnedPluginRecord> {
    if (!isObj(input)) return fail('REGISTER_INPUT_INVALID');
    // Exactly two inputs. A caller-supplied verified/enabled/authorized/state flag is refused, never ignored silently.
    for (const k of Object.keys(input)) if (k !== 'manifestJson' && k !== 'executablePath' && k !== 'codeInputPaths') return fail('REGISTER_INPUT_INVALID');
    const rawCode = input.codeInputPaths;
    if (rawCode !== undefined && (!Array.isArray(rawCode) || rawCode.length > MAX_CODE_INPUTS)) return fail('REGISTER_INPUT_INVALID');
    const { manifest, fingerprint } = parseManifest(input.manifestJson, maxManifest);
    const canonical = canonicalFile(input.executablePath);
    for (const op of Object.values(manifest.operations)) reconcileDeclaredExecutable(op.executablePolicy.executable, canonical);

    const existing = records.get(manifest.id);
    if (!existing && records.size >= MAX_PLUGINS) return fail('REGISTRY_FULL');
    const facts = await hashExecutable(canonical, maxExe);
    const codeInputs: PinnedCodeInput[] = [];
    for (const raw of (rawCode ?? []) as readonly unknown[]) {
      const cp = canonicalFile(raw); // existing regular file, not a link or junction alias, drive-letter path
      if (codeInputs.some((c) => sameFs(c.canonicalPath, cp))) return fail('REGISTER_INPUT_INVALID');
      const f = await hashExecutable(cp, maxExe);
      codeInputs.push({ canonicalPath: cp, sha256: f.sha256, sizeBytes: Number(f.size), fileId: f.fileId });
    }
    codeInputs.sort((a, b) => (a.canonicalPath.toLowerCase() < b.canonicalPath.toLowerCase() ? -1 : 1));
    const codeDigest = codeInputsDigest(codeInputs);
    if (existing) {
      if (existing.manifestFingerprint !== fingerprint) return fail('PLUGIN_CONFLICT');
      if (!sameFs(existing.executable.canonicalPath, canonical) || existing.executable.sha256 !== facts.sha256) return fail('EXECUTABLE_CONFLICT');
      if (existing.codeInputsSha256 !== codeDigest) return fail('EXECUTABLE_CONFLICT');
      return existing; // idempotent
    }
    const declaredCaps = manifest.capabilities ? { ...manifest.capabilities } : null;
    const record: PinnedPluginRecord = deepFreeze({
      pluginId: manifest.id,
      kind: manifest.kind,
      name: manifest.name,
      version: manifest.version,
      description: manifest.description,
      manifestFingerprint: fingerprint,
      executable: {
        canonicalPath: canonical,
        sha256: facts.sha256,
        sizeBytes: Number(facts.size),
        fileId: facts.fileId,
        pinnedAt: new Date(now()).toISOString(),
      },
      codeInputs,
      codeInputsSha256: codeDigest,
      operations: summarize(manifest),
      declaredDriverCapabilities: declaredCaps,
      status: { ...STATUS, capabilitiesDeclared: true }, // operations are always declared (at least one is required)
    });
    records.set(manifest.id, record);
    return record;
  }

  async function revalidateNow(pluginId: string, opts?: { currentManifestJson?: string | Uint8Array }): Promise<RevalidationResult> {
    if (typeof pluginId !== 'string') return { ok: false, reason: 'INPUT_INVALID' };
    const record = records.get(pluginId);
    if (!record) return { ok: false, reason: 'UNKNOWN_PLUGIN' };
    if (opts?.currentManifestJson !== undefined) {
      try {
        if (parseManifest(opts.currentManifestJson, maxManifest).fingerprint !== record.manifestFingerprint) return { ok: false, reason: 'MANIFEST_CHANGED' };
      } catch {
        return { ok: false, reason: 'MANIFEST_CHANGED' };
      }
    }
    let canonical: string;
    try {
      canonical = canonicalFile(record.executable.canonicalPath);
    } catch {
      return { ok: false, reason: 'EXECUTABLE_MISSING' };
    }
    if (!sameFs(canonical, record.executable.canonicalPath)) return { ok: false, reason: 'EXECUTABLE_CHANGED' };
    let facts: FileFacts;
    try {
      facts = await hashExecutable(canonical, maxExe);
    } catch (e) {
      return { ok: false, reason: e instanceof CapabilityRegistryError && e.code === 'EXECUTABLE_PATH_INVALID' ? 'EXECUTABLE_MISSING' : 'EXECUTABLE_CHANGED' };
    }
    // Hash first, identity second: replaced-with-identical-bytes is reported too (fail closed), because the file is not the one that was pinned.
    if (facts.sha256 !== record.executable.sha256 || Number(facts.size) !== record.executable.sizeBytes || facts.fileId !== record.executable.fileId) {
      return { ok: false, reason: 'EXECUTABLE_CHANGED' };
    }
    for (const ci of record.codeInputs) {
      let cp: string;
      try { cp = canonicalFile(ci.canonicalPath); } catch { return { ok: false, reason: 'CODE_INPUT_MISSING' }; }
      if (!sameFs(cp, ci.canonicalPath)) return { ok: false, reason: 'CODE_INPUT_CHANGED' };
      let f: FileFacts;
      try { f = await hashExecutable(cp, maxExe); } catch (e) { return { ok: false, reason: e instanceof CapabilityRegistryError && e.code === 'EXECUTABLE_PATH_INVALID' ? 'CODE_INPUT_MISSING' : 'CODE_INPUT_CHANGED' }; }
      if (f.sha256 !== ci.sha256 || Number(f.size) !== ci.sizeBytes || f.fileId !== ci.fileId) return { ok: false, reason: 'CODE_INPUT_CHANGED' };
    }
    return { ok: true, record };
  }

  return Object.freeze({
    register: (input: RegisterInput) => serialized(() => registerNow(input)),
    list: () => Object.freeze([...records.values()]),
    get: (pluginId: string) => (typeof pluginId === 'string' ? records.get(pluginId) : undefined),
    revalidate: (pluginId: string, opts?: { currentManifestJson?: string | Uint8Array }) => serialized(() => revalidateNow(pluginId, opts)),
    inspectOperation: (pluginId: string, operationId: string, opts?: { currentManifestJson?: string | Uint8Array }) =>
      serialized(async (): Promise<OperationInspection> => {
        if (typeof operationId !== 'string') return { ok: false, reason: 'INPUT_INVALID' };
        const r = await revalidateNow(pluginId, opts);
        if (!r.ok) return r;
        const operation = r.record.operations.find((o) => o.operationId === operationId);
        if (!operation) return { ok: false, reason: 'UNKNOWN_OPERATION' };
        return { ok: true, record: r.record, operation };
      }),
  });
}
