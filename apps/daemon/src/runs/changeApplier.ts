import { createHash, randomBytes } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { PR_LIMITS, readProjectFileWhole, walkProjectPath } from '../context/projectReadService.js';
import type { CpNormalizedOp, CpProposal } from '../context/changeProposal.js';

/**
 * C05 TRUSTED CHANGE APPLIER (SW-080). Applies ONE already-approved, already-revalidated proposal to a run workspace. The model never holds a write tool: this runs in the daemon,
 * only after C03 consumed a single-use APPLY grant, and it trusts nothing but the proposal's own bytes and the workspace on disk.
 *
 * Safety model:
 *   - WRITE-AHEAD JOURNAL in a daemon-private directory (never inside the workspace): before any mutation the journal records every operation, and a backup of every preimage is written
 *     there. The journal is rewritten atomically (temp + rename) around every step, so a crash always leaves a readable account of what was started.
 *   - Every path is re-walked with the no-link, no-alias reader at the moment of use; modify/delete/rename re-check the preimage hash; create uses an exclusive create.
 *   - After the last operation every touched path is read back and compared with the proposal. Any failure triggers a ROLLBACK from the backups, which is itself verified.
 *   - A rollback that cannot be proven complete is reported as ROLLBACK_INCOMPLETE with the affected paths. It is never retried silently and the proposal is never re-applied.
 *   - recover() after a crash NEVER re-applies: it rolls back from the journal (restoring preimages is idempotent) and reports the outcome.
 */

const sha = (b: string | Uint8Array): string => createHash('sha256').update(b).digest('hex');
export type JournalState = 'PREPARED' | 'APPLYING' | 'APPLIED' | 'ROLLED_BACK' | 'ROLLBACK_INCOMPLETE';
interface JournalOp { index: number; op: CpNormalizedOp['op']; path: string; to?: string; preimageSha256?: string; expectedSha256?: string; backup?: string; started: boolean; done: boolean }
interface Journal { schema: 'my-centcom.apply-journal/1'; proposalId: string; proposalDigest: string; state: JournalState; ops: JournalOp[]; unrestored?: string[] }

export type ApplyResult =
  | { readonly ok: true; readonly state: 'APPLIED'; readonly changed: readonly { path: string; sha256: string | null }[] }
  | { readonly ok: false; readonly code: string; readonly state: 'ROLLED_BACK' | 'ROLLBACK_INCOMPLETE' | 'NOT_STARTED'; readonly detail: string; readonly unrestored: readonly string[]; readonly ioFailure?: AtomicFailure; readonly rollbackIoFailure?: AtomicFailure };

// Content-free evidence: never persist raw OS messages (which contain paths).
interface AtomicFailure { stage: 'OPEN' | 'WRITE' | 'FLUSH' | 'CLOSE' | 'REPLACE'; code: string; syscall: string; errno?: number; targetSha256: string }
class AtomicWriteError extends Error {
  readonly evidence: AtomicFailure;
  constructor(stage: AtomicFailure['stage'], file: string, cause: unknown) {
    const e = cause as NodeJS.ErrnoException;
    super('ATOMIC_' + stage + '_' + (e.code ?? 'UNKNOWN'));
    this.evidence = { stage, code: String(e.code ?? 'UNKNOWN').slice(0, 40), syscall: String(e.syscall ?? 'UNKNOWN').slice(0, 40), ...(typeof e.errno === 'number' ? { errno: e.errno } : {}), targetSha256: sha(file) };
  }
}
export function persistenceFailure(e: unknown): AtomicFailure | undefined { return e instanceof AtomicWriteError ? e.evidence : undefined; }

/** Thrown by fault injection to emulate a process death: the applier deliberately does NOT clean up after it, exactly like a killed process. */
export class SimulatedCrash extends Error { constructor(public readonly at: string) { super('SIMULATED_CRASH ' + at); } }
export interface ApplyFaults {
  // Trusted test composition only; no HTTP request can supply these callbacks.
  before?: (stage: string, index: number, atomic?: { targetFile: string; tempFile: string }) => void;
  failWith?: (stage: string, index: number) => string | undefined;
}

const segsOf = (rel: string): string[] => rel.split('/');
function writeAtomic(file: string, text: string | Uint8Array, faults?: ApplyFaults, kind = 'PROJECT'): void {
  const tmp = file + '.' + randomBytes(4).toString('hex') + '.tmp';
  let fd: number | undefined, owned = false;
  const step = <T>(stage: AtomicFailure['stage'], f: () => T): T => {
    try { faults?.before?.(`${kind}_${stage}`, 0, { targetFile: file, tempFile: tmp }); return f(); }
    catch (e) { if (e instanceof SimulatedCrash) throw e; throw new AtomicWriteError(stage, file, e); }
  };
  try {
    fd = step('OPEN', () => openSync(tmp, 'wx')); owned = true;
    step('WRITE', () => writeFileSync(fd!, text));
    step('FLUSH', () => fsyncSync(fd!));
    step('CLOSE', () => closeSync(fd!)); fd = undefined;
    // Windows readers/scanners may temporarily deny delete sharing. Retry only
    // that bounded replacement failure, keeping the flushed temp and old target;
    // never unlink the target or re-run an operation. Persistent denial fails.
    for (let attempt = 0; ; attempt += 1) {
      try { step('REPLACE', () => renameSync(tmp, file)); break; }
      catch (e) {
        const code = persistenceFailure(e)?.code;
        if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes(code ?? '') || attempt >= 5) throw e;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, [10, 20, 40, 80, 100][attempt]);
      }
    }
  } finally {
    if (fd !== undefined) { try { closeSync(fd); } catch { /* original failure remains authoritative */ } }
    if (owned && existsSync(tmp)) { try { unlinkSync(tmp); } catch { /* only our exclusive temp; recovery trusts journal.json, not temps */ } }
  }
}
const journalFile = (dir: string): string => join(dir, 'journal.json');

function readState(root: string, rel: string): { exists: false } | { exists: true; sha256: string; bytes: Buffer } | { exists: 'UNSAFE'; code: string } {
  const n = walkProjectPath(root, segsOf(rel), 'file');
  if (!n.ok) return n.code === 'PATH_NOT_FOUND' ? { exists: false } : { exists: 'UNSAFE', code: n.code };
  const w = readProjectFileWhole(n.value, root, segsOf(rel), PR_LIMITS.maxFileBytes);
  return w.ok ? { exists: true, sha256: sha(w.value.bytes), bytes: w.value.bytes } : { exists: 'UNSAFE', code: w.code };
}
function parentDirOk(root: string, rel: string): boolean {
  const s = segsOf(rel); return s.length === 1 || walkProjectPath(root, s.slice(0, -1), 'directory').ok;
}
const abs = (root: string, rel: string): string => join(root, ...segsOf(rel));

function persist(dir: string, j: Journal, faults?: ApplyFaults): void { const f = journalFile(dir); writeAtomic(f, JSON.stringify(j), faults, 'JOURNAL'); }

/** Restores every started operation in reverse order, then PROVES the restoration. */
function rollback(root: string, dir: string, j: Journal, faults?: ApplyFaults): { state: 'ROLLED_BACK' | 'ROLLBACK_INCOMPLETE'; unrestored: string[]; ioFailure?: AtomicFailure } {
  const bad: string[] = [];
  for (const o of [...j.ops].reverse()) {
    if (!o.started) continue;
    try {
      if (o.op === 'create') {
        const cur = readState(root, o.path);
        if (cur.exists === true) { if (cur.sha256 === o.expectedSha256) unlinkSync(abs(root, o.path)); else bad.push(o.path); } // never delete something we did not write
        else if (cur.exists === 'UNSAFE') bad.push(o.path);
      } else if (o.op === 'modify' || o.op === 'delete') {
        const pre = readFileSync(join(dir, o.backup as string));
        if (sha(pre) !== o.preimageSha256) { bad.push(o.path); continue; }
        const cur = readState(root, o.path);
        if (cur.exists === 'UNSAFE') { bad.push(o.path); continue; }
        if (cur.exists === true && cur.sha256 === o.preimageSha256) continue; // already original
        if (o.op === 'modify') { if (cur.exists !== true || cur.sha256 === o.expectedSha256) writeAtomic(abs(root, o.path), pre, faults); else bad.push(o.path); }
        else if (cur.exists === false) writeFileSync(abs(root, o.path), pre, { flag: 'wx' });
        else bad.push(o.path);
      } else {
        const from = readState(root, o.path); const to = readState(root, o.to as string);
        if (from.exists === false && to.exists === true && to.sha256 === o.preimageSha256) renameSync(abs(root, o.to as string), abs(root, o.path));
        else if (!(from.exists === true && from.sha256 === o.preimageSha256 && to.exists === false)) bad.push(o.path);
      }
    } catch { bad.push(o.path); }
  }
  // proof: every touched path is back to its preimage state
  for (const o of j.ops) {
    if (!o.started) continue;
    const check = (rel: string, want: string | null): void => { const c = readState(root, rel); const ok = want === null ? c.exists === false : c.exists === true && c.sha256 === want; if (!ok && !bad.includes(rel)) bad.push(rel); };
    if (o.op === 'create') check(o.path, null);
    else if (o.op === 'rename') { check(o.path, o.preimageSha256 as string); check(o.to as string, null); }
    else check(o.path, o.preimageSha256 as string);
  }
  const state = bad.length === 0 ? 'ROLLED_BACK' : 'ROLLBACK_INCOMPLETE';
  j.state = state; j.unrestored = [...new Set(bad)];
  try { persist(dir, j, faults); }
  catch (e) { return { state: 'ROLLBACK_INCOMPLETE', unrestored: [...new Set([...bad, 'journal durability unverified'])], ...(persistenceFailure(e) ? { ioFailure: persistenceFailure(e) } : {}) }; }
  return { state, unrestored: [...new Set(bad)] };
}

export function applyProposal(i: { workspaceRoot: string; journalDir: string; proposalId: string; proposalDigest: string; proposal: CpProposal; faults?: ApplyFaults }): ApplyResult {
  const { workspaceRoot: root, journalDir: dir, proposal } = i;
  const F = i.faults;
  if (existsSync(journalFile(dir))) return { ok: false, code: 'JOURNAL_EXISTS', state: 'NOT_STARTED', detail: 'a journal already exists for this proposal; it is never re-applied', unrestored: [] };
  // Reserve the whole journal directory atomically, including create-only
  // proposals with no preimage backup to accidentally act as a lock.
  mkdirSync(dirname(dir), { recursive: true });
  try { mkdirSync(dir); } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'EEXIST') return { ok: false, code: 'JOURNAL_EXISTS', state: 'NOT_STARTED', detail: 'journal directory already reserved; never overwritten or re-applied', unrestored: [] };
    throw e;
  }
  const j: Journal = { schema: 'my-centcom.apply-journal/1', proposalId: i.proposalId, proposalDigest: i.proposalDigest, state: 'PREPARED', ops: [] };
  // ---- prepare: validate every operation against the workspace NOW and back up every preimage, before the first mutation ----
  for (let k = 0; k < proposal.operations.length; k += 1) {
    const o = proposal.operations[k];
    const op: JournalOp = { index: k, op: o.op, path: o.path, ...(o.to ? { to: o.to } : {}), ...(o.preimageSha256 ? { preimageSha256: o.preimageSha256 } : {}), ...(o.contentSha256 ? { expectedSha256: o.contentSha256 } : {}), started: false, done: false };
    if (o.op !== 'create') {
      const cur = readState(root, o.path);
      if (cur.exists !== true || cur.sha256 !== o.preimageSha256) return { ok: false, code: 'PREIMAGE_CHANGED', state: 'NOT_STARTED', detail: `operation ${k}: the file is not in the approved state`, unrestored: [] };
      if (o.op !== 'rename') { op.backup = `b${k}.bin`; writeFileSync(join(dir, op.backup), cur.bytes, { flag: 'wx', flush: true }); }
    } else {
      const cur = readState(root, o.path);
      if (cur.exists !== false || !parentDirOk(root, o.path)) return { ok: false, code: 'TARGET_NOT_FREE', state: 'NOT_STARTED', detail: `operation ${k}: the create target is not free`, unrestored: [] };
    }
    if (o.op === 'rename') { const t = readState(root, o.to as string); if (t.exists !== false || !parentDirOk(root, o.to as string)) return { ok: false, code: 'TARGET_NOT_FREE', state: 'NOT_STARTED', detail: `operation ${k}: the rename target is not free`, unrestored: [] }; }
    j.ops.push(op);
  }
  persist(dir, j, F);
  j.state = 'APPLYING'; persist(dir, j, F);

  const fail = (code: string, detail: string): ApplyResult => { const r = rollback(root, dir, j, F); return { ok: false, code, state: r.state, detail, unrestored: r.unrestored, ...(r.ioFailure ? { rollbackIoFailure: r.ioFailure } : {}) }; };
  try {
    for (let k = 0; k < proposal.operations.length; k += 1) {
      const o = proposal.operations[k]; const jo = j.ops[k];
      F?.before?.('BEFORE_OP', k);
      const injected = F?.failWith?.('OP', k); if (injected) throw new Error(injected);
      jo.started = true; persist(dir, j, F); // started is durable BEFORE the mutation: a crash mid-operation is therefore always covered by rollback
      F?.before?.('AFTER_START', k);
      if (o.op === 'create') {
        if (!parentDirOk(root, o.path)) return fail('PARENT_CHANGED', `operation ${k}`);
        writeFileSync(abs(root, o.path), o.content as string, { flag: 'wx' });
      } else if (o.op === 'modify') {
        const cur = readState(root, o.path); if (cur.exists !== true || cur.sha256 !== o.preimageSha256) return fail('PREIMAGE_CHANGED', `operation ${k}`);
        writeAtomic(abs(root, o.path), o.content as string, F);
      } else if (o.op === 'delete') {
        const cur = readState(root, o.path); if (cur.exists !== true || cur.sha256 !== o.preimageSha256) return fail('PREIMAGE_CHANGED', `operation ${k}`);
        unlinkSync(abs(root, o.path));
      } else {
        const cur = readState(root, o.path); const t = readState(root, o.to as string);
        if (cur.exists !== true || cur.sha256 !== o.preimageSha256 || t.exists !== false) return fail('PREIMAGE_CHANGED', `operation ${k}`);
        renameSync(abs(root, o.path), abs(root, o.to as string));
      }
      jo.done = true; persist(dir, j, F);
      F?.before?.('AFTER_OP', k);
    }
    // ---- verify: read every touched path back against the proposal ----
    const changed: { path: string; sha256: string | null }[] = [];
    for (const o of proposal.operations) {
      if (o.op === 'create' || o.op === 'modify') { const c = readState(root, o.path); if (c.exists !== true || c.sha256 !== o.contentSha256) return fail('VERIFY_FAILED', `${o.path} does not hold the approved bytes`); changed.push({ path: o.path, sha256: o.contentSha256 as string }); }
      else if (o.op === 'delete') { if (readState(root, o.path).exists !== false) return fail('VERIFY_FAILED', `${o.path} still exists`); changed.push({ path: o.path, sha256: null }); }
      else { const a = readState(root, o.path); const b = readState(root, o.to as string); if (a.exists !== false || b.exists !== true || b.sha256 !== o.preimageSha256) return fail('VERIFY_FAILED', `${o.path} was not renamed intact`); changed.push({ path: o.path, sha256: null }, { path: o.to as string, sha256: b.sha256 }); }
    }
    j.state = 'APPLIED'; persist(dir, j, F);
    return { ok: true, state: 'APPLIED', changed };
  } catch (e) {
    if (e instanceof SimulatedCrash) throw e; // a dead process cleans nothing up
    return { ...fail('APPLY_FAILED', String((e as Error).message).slice(0, 160)), ...(e instanceof AtomicWriteError ? { ioFailure: e.evidence } : {}) };
  }
}

/** After a daemon crash: an unfinished journal is rolled back (never re-applied) and the outcome is reported. A finished journal is reported as it is. */
export function recoverJournal(i: { workspaceRoot: string; journalDir: string }): { found: boolean; priorState?: JournalState; state?: JournalState; unrestored?: readonly string[] } {
  const f = journalFile(i.journalDir);
  if (!existsSync(f)) return existsSync(i.journalDir) ? { found: true, state: 'ROLLBACK_INCOMPLETE', unrestored: ['journal missing'] } : { found: false };
  let j: Journal;
  try { j = JSON.parse(readFileSync(f, 'utf8')) as Journal; } catch { return { found: true, priorState: 'ROLLBACK_INCOMPLETE', state: 'ROLLBACK_INCOMPLETE', unrestored: ['journal unreadable'] }; }
  if (j.state === 'APPLIED' || j.state === 'ROLLED_BACK' || j.state === 'ROLLBACK_INCOMPLETE') return { found: true, priorState: j.state, state: j.state, unrestored: j.unrestored ?? [] };
  const prior = j.state;
  const r = rollback(i.workspaceRoot, i.journalDir, j);
  return { found: true, priorState: prior, state: r.state, unrestored: r.unrestored };
}

export const __journalFileForTests = journalFile;
