import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync, realpathSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { PairedAuthority } from '../../apps/daemon/dist/projects/pairedAuthority.js';

// TEST-ONLY child processes: they exist solely to contend on the SQLite file. The secure daemon
// path itself spawns nothing. Limits: 15 s and 256 KiB output per child, shell:false, windowsHide:true.
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = realpathSync.native(resolve(HERE, '..', '..'));
const WORKER = join(ROOT, 'tests', 'fixtures', 'b02LedgerWorker.mjs');
const BASE = join(ROOT, '.switchyard-dev', 'cache', 'sw034-b02c');
const ORIGIN = 'chrome-extension://' + 'd'.repeat(32);
const MAX_OUTPUT = 256 * 1024;
const TIMEOUT_MS = 15_000;

const live = new Set();
let dir, dbFile, principalId;

function runWorker(mode, label, startAt) {
  const child = spawn(process.execPath, [WORKER, dbFile, principalId, mode, String(startAt), label], {
    shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], cwd: ROOT,
    env: { ...process.env, TEMP: join(dir, 'tmp'), TMP: join(dir, 'tmp'), TMPDIR: join(dir, 'tmp') },
  });
  live.add(child);
  let out = '', err = '', bytes = 0, killed = null;
  const cap = (d, which) => {
    bytes += d.length;
    if (bytes > MAX_OUTPUT) { killed = 'OUTPUT_LIMIT'; child.kill('SIGKILL'); return; }
    if (which === 'o') out += d.toString('utf8'); else err += d.toString('utf8');
  };
  child.stdout.on('data', (d) => cap(d, 'o'));
  child.stderr.on('data', (d) => cap(d, 'e'));
  const timer = setTimeout(() => { killed = 'TIMEOUT'; child.kill('SIGKILL'); }, TIMEOUT_MS);
  return new Promise((res) => {
    child.once('exit', (code) => {
      clearTimeout(timer);
      live.delete(child);
      res({ pid: child.pid, code, killed, err, result: out.trim() ? JSON.parse(out.trim().split('\n').pop()) : undefined });
    });
  });
}

/** Two independent OS processes released at the same instant. */
async function race(modeA, modeB) {
  const startAt = Date.now() + 1500;
  return Promise.all([runWorker(modeA, 'A', startAt), runWorker(modeB, 'B', startAt)]);
}

function counts(filter = '') {
  const db = new DatabaseSync(dbFile, { readOnly: true });
  try {
    return {
      runs: db.prepare(`SELECT count(*) AS n FROM run_intents ${filter}`).get().n,
      events: db.prepare('SELECT count(*) AS n FROM run_events').get().n,
      orphanEvents: db.prepare('SELECT count(*) AS n FROM run_events WHERE run_id NOT IN (SELECT run_id FROM run_intents)').get().n,
      shortRuns: db.prepare('SELECT count(*) AS n FROM run_intents r WHERE (SELECT count(*) FROM run_events e WHERE e.run_id = r.run_id) <> 2').get().n,
    };
  } finally { db.close(); }
}
// SW-052: accepted prompts are immutable snapshots (database triggers forbid UPDATE/DELETE of prompt_snapshots), so a test cannot "clear" runs
// by deleting rows any more. Each test starts from a brand-new database file with the same project and principal setup instead.
let repoDir;
function buildFreshDatabase() {
  for (const suffix of ['', '-wal', '-shm']) rmSync(dbFile + suffix, { force: true });
  const ledger = new SqliteLedger(dbFile);
  try {
    const authority = new PairedAuthority({ ledger, resolveVerifiedOperationEffect: () => ({ effectClass: 'read', verified: true }) });
    authority.registerApprovedProject('project.disposable', repoDir);
    const ch = authority.issuePairingChallenge(ORIGIN);
    const paired = authority.completePairing(ch.challengeId, ch.code, ORIGIN);
    assert.ok(paired.ok);
    principalId = paired.principalId;
  } finally { ledger.close(); }
}
const reset = () => buildFreshDatabase();

before(() => {
  mkdirSync(BASE, { recursive: true });
  dir = join(BASE, 'multiwriter-' + randomBytes(6).toString('hex'));
  mkdirSync(dir);
  writeFileSync(join(dir, '.sw034-owner'), 'owned by b02-multiwriter.test.mjs\n', { flag: 'wx' });
  mkdirSync(join(dir, 'tmp'));
  const repo = join(dir, 'repo');
  mkdirSync(repo);
  execFileSync('git', ['init'], { cwd: repo, windowsHide: true, stdio: 'ignore' });
  repoDir = repo;
  dbFile = join(dir, 'ledger.db');
  buildFreshDatabase();
});
after(() => {
  for (const c of live) c.kill('SIGKILL');
  if (dir && existsSync(join(dir, '.sw034-owner'))) rmSync(dir, { recursive: true, force: true });
});

describe('SW-034 two real OS processes contending on one SQLite ledger (serialized writes, not launch coordination)', () => {
  it('same principal and identical idempotent request: exactly one CREATED and one DUPLICATE, one run, two events', async () => {
    reset();
    const results = await race('same', 'same');
    for (const r of results) { assert.equal(r.code, 0, r.err); assert.equal(r.killed, null); }
    assert.notEqual(results[0].pid, results[1].pid, 'distinct processes');
    assert.notEqual(results[0].pid, process.pid);
    const kinds = results.map((r) => r.result.kind).sort();
    assert.deepEqual(kinds, ['CREATED', 'DUPLICATE'], JSON.stringify(results.map((r) => r.result)));
    assert.equal(results[0].result.runId, results[1].result.runId);
    const c = counts();
    assert.deepEqual(c, { runs: 1, events: 2, orphanEvents: 0, shortRuns: 0 });
  });

  it('same idempotency key with conflicting payload: one CREATED and one CONFLICT, no second run, no partial transaction', async () => {
    reset();
    const results = await race('conflict', 'conflict');
    for (const r of results) { assert.equal(r.code, 0, r.err); assert.equal(r.killed, null); }
    assert.deepEqual(results.map((r) => r.result.kind).sort(), ['CONFLICT', 'CREATED'], JSON.stringify(results.map((r) => r.result)));
    assert.deepEqual(counts(), { runs: 1, events: 2, orphanEvents: 0, shortRuns: 0 });
  });

  it('distinct requests from two processes both commit whole; every run has exactly its two ordered events', async () => {
    reset();
    const results = await race('distinct', 'distinct');
    for (const r of results) { assert.equal(r.code, 0, r.err); assert.equal(r.result.kind, 'CREATED'); }
    assert.notEqual(results[0].result.runId, results[1].result.runId);
    assert.deepEqual(counts(), { runs: 2, events: 4, orphanEvents: 0, shortRuns: 0 });
  });

  it('after the workers exit: no surviving owned child and the database reopens cleanly with the same data', async () => {
    assert.equal(live.size, 0, 'no surviving child process');
    const ledger = new SqliteLedger(dbFile);
    try {
      const rows = new DatabaseSync(dbFile, { readOnly: true });
      try { assert.equal(rows.prepare('PRAGMA integrity_check').get().integrity_check, 'ok'); } finally { rows.close(); }
    } finally { ledger.close(); }
    assert.equal(counts().runs, 2);
  });
});
