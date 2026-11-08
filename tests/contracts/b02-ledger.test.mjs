import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger, sha256Hex, SCHEMA_V1_SQL, LEDGER_SCHEMA_VERSION } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { DurableIntentCoordinator } from '../../apps/daemon/dist/runs/durableIntentCoordinator.js';

const BASE = resolve('.switchyard-dev/cache/sw031-b02');
const ORIGIN = 'chrome-extension://' + 'a'.repeat(32);
const T0 = Date.parse('2026-11-05T12:00:00.000Z');

let dir;
const dbPath = (n) => join(dir, n);

// Every SQLite handle opened by this file is tracked so that a failing assertion can never leave a handle
// open (which on Windows blocks deletion of the scratch directory).
const handles = [];
const L = (p) => { const l = new SqliteLedger(p); handles.push(l); return l; };
const R = (p, o) => { const d = o ? new DatabaseSync(p, o) : new DatabaseSync(p); handles.push(d); return d; };
function closeTracked() {
  for (const h of handles.splice(0)) { try { h.close(); } catch { /* already closed */ } }
}

before(() => {
  mkdirSync(BASE, { recursive: true });
  dir = join(BASE, 'ledger-' + randomBytes(6).toString('hex'));
  mkdirSync(dir); // create-only: throws if present
  writeFileSync(join(dir, '.sw031-owner'), 'owned by SW-031 b02-ledger.test.mjs\n', { flag: 'wx' });
});
after(() => {
  closeTracked();
  // Not swallowed: if a handle were still open, removal would throw and the failure would be visible.
  if (dir && existsSync(join(dir, '.sw031-owner'))) rmSync(dir, { recursive: true, force: true });
});

function seed(ledger) {
  ledger.insertProject('project.t', join(dir, 'proj'), new Date(T0).toISOString());
  ledger.insertChallenge('chal.1', ORIGIN, sha256Hex('CODE'), new Date(T0 + 120000).toISOString());
  const r = ledger.redeemPairing({
    challengeId: 'chal.1', origin: ORIGIN, codeSha256: sha256Hex('CODE'), nowMs: T0,
    principalId: 'prin.1', tokenSha256: sha256Hex('TOKEN-1'), tokenExpiresAtIso: new Date(T0 + 86400000).toISOString(),
  });
  assert.equal(r, 'OK');
}

const intent = (over = {}) => ({
  runId: 'run.' + randomBytes(8).toString('hex'), principalId: 'prin.1', requestId: 'req.1',
  idempotencyKey: 'idem.1', fingerprint: sha256Hex('fp'), projectId: 'project.t', pluginId: 'plugin.x',
  operationId: 'op.x', promptText: 'p', nowIso: new Date(T0).toISOString(),
  states: [{ state: 'CREATED', reason: 'a' }, { state: 'AWAITING_USER_APPROVAL', reason: 'b' }], ...over,
});

describe('B02-A SQLite ledger (C09)', () => {
  it('initializes the current schema version (7 since SW-062) with WAL, foreign keys and busy timeout; reopening is idempotent', () => {
    const p = dbPath('schema.db');
    const l = L(p);
    l.close();
    const l2 = L(p);
    l2.close();
    const raw = R(p);
    assert.equal(LEDGER_SCHEMA_VERSION, 8, 'SW-068 execution evidence; SW-051/SW-052/SW-058/SW-060/SW-062 additive migrations; a further bump must update this oracle deliberately');
    assert.equal(raw.prepare('PRAGMA user_version').get().user_version, LEDGER_SCHEMA_VERSION);
    assert.equal(raw.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
    const tables = raw.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
    for (const t of ['projects', 'principals', 'grants', 'pairing_challenges', 'run_intents', 'run_events', 'approval_challenges', 'run_launches', 'run_output_events', 'run_outcomes', 'git_observations', 'prompt_snapshots', 'return_snapshots', 'provisioned_operations']) {
      assert.ok(tables.includes(t), 'missing table ' + t);
    }
    raw.close();
  });

  it('stores only digests: neither token nor pairing code appears in the database files', () => {
    const p = dbPath('secrets.db');
    const l = L(p);
    seed(l);
    l.close();
    const bytes = readFileSync(p).toString('latin1') + (existsSync(p + '-wal') ? readFileSync(p + '-wal').toString('latin1') : '');
    assert.ok(!bytes.includes('TOKEN-1'));
    assert.ok(!bytes.includes('CODE'));
    assert.ok(bytes.includes(sha256Hex('TOKEN-1')));
  });

  it('pairing redemption is single use, expires, and persists failed attempts across reopen', () => {
    const p = dbPath('pair.db');
    let l = L(p);
    l.insertChallenge('c.a', ORIGIN, sha256Hex('RIGHT'), new Date(T0 + 120000).toISOString());
    const base = { challengeId: 'c.a', origin: ORIGIN, nowMs: T0, principalId: 'prin.a', tokenSha256: sha256Hex('t'), tokenExpiresAtIso: new Date(T0 + 1e6).toISOString() };
    for (let i = 0; i < 5; i++) assert.equal(l.redeemPairing({ ...base, codeSha256: sha256Hex('WRONG' + i) }), 'INVALID');
    l.close();
    l = L(p); // attempts survive restart
    assert.equal(l.redeemPairing({ ...base, codeSha256: sha256Hex('RIGHT') }), 'LOCKED');
    l.insertChallenge('c.b', ORIGIN, sha256Hex('RIGHT'), new Date(T0 + 120000).toISOString());
    const b = { ...base, challengeId: 'c.b' };
    assert.equal(l.redeemPairing({ ...b, origin: 'chrome-extension://' + 'b'.repeat(32), codeSha256: sha256Hex('RIGHT') }), 'ORIGIN');
    assert.equal(l.redeemPairing({ ...b, nowMs: T0 + 120001, codeSha256: sha256Hex('RIGHT') }), 'EXPIRED');
    assert.equal(l.redeemPairing({ ...b, codeSha256: sha256Hex('RIGHT') }), 'OK');
    assert.equal(l.redeemPairing({ ...b, principalId: 'prin.other', tokenSha256: sha256Hex('t2'), codeSha256: sha256Hex('RIGHT') }), 'USED');
    assert.equal(l.redeemPairing({ ...base, challengeId: 'nope', codeSha256: sha256Hex('RIGHT') }), 'INVALID');
    l.close();
  });

  it('reserveIntent writes the run and two ordered events atomically; replay and conflicts behave', () => {
    const l = L(dbPath('intent.db'));
    seed(l);
    const first = l.reserveIntent(intent({ runId: 'run.fixed' }));
    assert.equal(first.kind, 'CREATED');
    assert.equal(l.countEvents('run.fixed'), 2);
    const dup = l.reserveIntent(intent({ runId: 'run.other' }));
    assert.equal(dup.kind, 'DUPLICATE');
    assert.equal(dup.run.runId, 'run.fixed');
    assert.equal(l.countEvents('run.fixed'), 2);
    assert.equal(l.reserveIntent(intent({ fingerprint: sha256Hex('different') })).kind, 'CONFLICT');
    assert.equal(l.reserveIntent(intent({ requestId: 'req.2' })).kind, 'CONFLICT'); // same key, new request id
    assert.equal(l.reserveIntent(intent({ idempotencyKey: 'idem.2' })).kind, 'CONFLICT'); // same request id, new key
    l.close();
  });

  it('a failed reservation rolls back completely (foreign key violation leaves no run or event rows)', () => {
    const p = dbPath('rollback.db');
    const l = L(p);
    seed(l);
    assert.throws(() => l.reserveIntent(intent({ projectId: 'project.missing', runId: 'run.rb' })));
    l.close();
    const raw = R(p);
    assert.equal(raw.prepare('SELECT COUNT(*) n FROM run_intents').get().n, 0);
    assert.equal(raw.prepare('SELECT COUNT(*) n FROM run_events').get().n, 0);
    raw.close();
  });

  it('SQL metacharacters are stored as data (parameterized statements)', () => {
    const p = dbPath('inject.db');
    const l = L(p);
    seed(l);
    const evil = "x'); DROP TABLE run_intents; --";
    assert.equal(l.reserveIntent(intent({ requestId: evil, idempotencyKey: evil, promptText: evil })).kind, 'CREATED');
    l.close();
    const raw = R(p);
    assert.equal(raw.prepare('SELECT prompt_text p FROM run_intents').get().p, evil);
    raw.close();
  });

  it('table CHECK constraints reject an unknown lifecycle state', () => {
    const p = dbPath('check.db');
    const l = L(p);
    seed(l);
    l.close();
    const raw = R(p);
    raw.exec('PRAGMA foreign_keys=ON');
    assert.throws(() => raw.exec("INSERT INTO run_intents VALUES ('r','prin.1','q','k','" + sha256Hex('x') + "','project.t','p','o','t','BOGUS','a','a')"));
    raw.close();
  });

  it('restart recovery moves only possibly-executing runs to UNKNOWN, exactly once, never to a runnable state', () => {
    const p = dbPath('recover.db');
    let l = L(p);
    seed(l);
    l.close();
    const raw = R(p);
    raw.exec('PRAGMA foreign_keys=ON');
    const states = ['CREATED', 'AWAITING_USER_APPROVAL', 'QUEUED', 'STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED', 'COMPLETED', 'FAILED', 'CANCELLED'];
    states.forEach((s, i) => {
      raw.prepare("INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
        .run('run.' + s, 'prin.1', 'rq' + i, 'ik' + i, sha256Hex('f' + i), 'project.t', 'p', 'o', 't', s, '2026-11-05T12:00:00.000Z', '2026-11-05T12:00:00.000Z');
      raw.prepare("INSERT INTO run_events VALUES (?,?,?,?,?)").run('run.' + s, 1, s, '2026-11-05T12:00:00.000Z', 'seed');
    });
    raw.close();
    l = L(p);
    const c = new DurableIntentCoordinator(l, () => T0);
    assert.equal(c.recoverOnStartup(), 4);
    assert.equal(c.recoverOnStartup(), 0); // exactly once
    for (const s of states) {
      const row = l.getRunForPrincipal('prin.1', 'run.' + s);
      const expectUnknown = ['STARTING', 'RUNNING', 'WAITING_AGENT_APPROVAL', 'CANCEL_REQUESTED'].includes(s);
      assert.equal(row.lifecycleState, expectUnknown ? 'UNKNOWN' : s, s);
      assert.equal(l.countEvents('run.' + s), expectUnknown ? 2 : 1, s + ' events');
    }
    l.close();
    const chk = R(p);
    const reasons = chk.prepare("SELECT reason FROM run_events WHERE state='UNKNOWN'").all().map((r) => r.reason);
    assert.deepEqual(reasons, ['RESTART_UNCERTAIN', 'RESTART_UNCERTAIN', 'RESTART_UNCERTAIN', 'RESTART_UNCERTAIN']);
    chk.close();
  });
});

describe('SW-032 schema migration v1 -> v2 and atomic decisions (C09)', () => {
  const iso = new Date(T0).toISOString();
  function makeV1(name) {
    const p = dbPath(name);
    const raw = R(p);
    raw.exec('PRAGMA journal_mode=WAL');
    raw.exec('PRAGMA foreign_keys=ON');
    raw.exec(SCHEMA_V1_SQL);
    raw.exec('PRAGMA user_version=1');
    raw.prepare('INSERT INTO projects VALUES (?,?,?)').run('project.t', join(dir, 'proj'), iso);
    raw.prepare('INSERT INTO principals VALUES (?,?,?,?,1)').run('prin.1', ORIGIN, sha256Hex('TOKEN-1'), new Date(T0 + 86400000).toISOString());
    raw.prepare('INSERT INTO grants VALUES (?,?,?,?,?,?,?,1)').run('grant.1', 'prin.1', 'project.t', 'plugin.x', 'op.x', 'read', new Date(T0 + 3600000).toISOString());
    raw.prepare('INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').run('run.old', 'prin.1', 'req.old', 'idem.old', sha256Hex('fp-old'), 'project.t', 'plugin.x', 'op.x', 'old prompt', 'AWAITING_USER_APPROVAL', iso, iso);
    raw.prepare('INSERT INTO run_events VALUES (?,?,?,?,?)').run('run.old', 1, 'CREATED', iso, 'r');
    raw.prepare('INSERT INTO run_events VALUES (?,?,?,?,?)').run('run.old', 2, 'AWAITING_USER_APPROVAL', iso, 'r');
    raw.close();
    return p;
  }

  it('migrates a real v1 database to the current version without losing pending run, token, grant or idempotency data', () => {
    const p = makeV1('mig.db');
    let l = L(p);
    assert.equal(l.findPrincipalByTokenSha256(sha256Hex('TOKEN-1')).principalId, 'prin.1');
    assert.equal(l.findGrants('prin.1', 'project.t', 'plugin.x', 'op.x').length, 1);
    assert.equal(l.getRunForPrincipal('prin.1', 'run.old').lifecycleState, 'AWAITING_USER_APPROVAL');
    assert.equal(l.countEvents('run.old'), 2);
    const dup = l.reserveIntent(intent({ requestId: 'req.old', idempotencyKey: 'idem.old', fingerprint: sha256Hex('fp-old') }));
    assert.equal(dup.kind, 'DUPLICATE');
    l.close();
    l = L(p); // idempotent second startup
    assert.equal(l.countEvents('run.old'), 2);
    l.close();
    const raw = R(p);
    assert.equal(raw.prepare('PRAGMA user_version').get().user_version, LEDGER_SCHEMA_VERSION);
    assert.ok(raw.prepare("SELECT 1 FROM sqlite_master WHERE name='approval_challenges'").get());
    assert.ok(raw.prepare("SELECT 1 FROM sqlite_master WHERE name='run_launches'").get());
    raw.close();
  });

  it('a failed migration rolls back completely and leaves the database at version 1', () => {
    const p = makeV1('mig-fail.db');
    const raw = R(p);
    raw.exec('CREATE TABLE approval_challenges_run_idx (x)'); // makes the second migration statement fail after the first succeeded
    raw.close();
    assert.throws(() => L(p));
    const chk = R(p);
    assert.equal(chk.prepare('PRAGMA user_version').get().user_version, 1);
    assert.equal(chk.prepare("SELECT 1 FROM sqlite_master WHERE name='approval_challenges'").get(), undefined);
    assert.equal(chk.prepare('SELECT COUNT(*) n FROM run_intents').get().n, 1);
    chk.close();
  });

  it('a database with a newer schema version fails closed', () => {
    const p = dbPath('future.db');
    const raw = R(p);
    raw.exec(`PRAGMA user_version=${LEDGER_SCHEMA_VERSION + 1}`);
    raw.close();
    assert.throws(() => L(p), /LEDGER_SCHEMA_TOO_NEW/);
  });

  function seedApproval(l) {
    seed(l);
    l.reserveIntent(intent({ runId: 'run.a' }));
    l.insertApprovalChallenge({ approvalId: 'appr.0123456789abcdef', runId: 'run.a', principalId: 'prin.1', codeSha256: sha256Hex('C'), fingerprint: sha256Hex('fp'), expiresAtIso: new Date(T0 + 60000).toISOString(), createdAtIso: iso });
  }
  const approvePlan = () => ({ kind: 'APPLY', consumeApproval: true, states: [{ state: 'QUEUED', reason: 'TRUSTED_LOCAL_CHALLENGE' }] });

  it('a mid-transaction write failure rolls back the consumed challenge, state change and events', () => {
    const p = dbPath('atomic.db');
    const l = L(p);
    seedApproval(l);
    l.close();
    const raw = R(p);
    raw.exec("CREATE TRIGGER fail_queued BEFORE INSERT ON run_events WHEN NEW.state='QUEUED' BEGIN SELECT RAISE(ABORT,'injected failure'); END");
    raw.close();
    const l2 = L(p);
    assert.throws(() => l2.applyDecision('prin.1', 'run.a', 'appr.0123456789abcdef', iso, approvePlan));
    assert.equal(l2.getRunForPrincipal('prin.1', 'run.a').lifecycleState, 'AWAITING_USER_APPROVAL');
    assert.equal(l2.countEvents('run.a'), 2);
    l2.close();
    const chk = R(p);
    assert.equal(chk.prepare('SELECT consumed_at FROM approval_challenges').get().consumed_at, null);
    chk.close();
  });

  it('a throwing decision callback rolls back; a successful one consumes once with gap-free sequence numbers', () => {
    const p = dbPath('decide.db');
    const l = L(p);
    seedApproval(l);
    assert.throws(() => l.applyDecision('prin.1', 'run.a', 'appr.0123456789abcdef', iso, () => { throw new Error('boom'); }));
    assert.equal(l.countEvents('run.a'), 2);
    const ok = l.applyDecision('prin.1', 'run.a', 'appr.0123456789abcdef', iso, approvePlan);
    assert.equal(ok.kind, 'APPLIED');
    // A second connection racing on the same proof cannot consume it again.
    const l2 = L(p);
    assert.throws(() => l2.applyDecision('prin.1', 'run.a', 'appr.0123456789abcdef', iso, approvePlan));
    assert.equal(l2.countEvents('run.a'), 3);
    assert.equal(l2.applyDecision('prin.2', 'run.a', undefined, iso, approvePlan).kind, 'NOT_FOUND');
    l2.close();
    l.close();
    const chk = R(p);
    assert.deepEqual(chk.prepare('SELECT sequence_no n FROM run_events WHERE run_id=? ORDER BY 1').all('run.a').map((r) => r.n), [1, 2, 3]);
    chk.close();
  });

  it('recovery uses the injected shared validator: a rejecting validator rolls everything back', () => {
    const p = dbPath('validator.db');
    const l = L(p);
    seed(l);
    l.close();
    const raw = R(p);
    raw.exec('PRAGMA foreign_keys=ON');
    raw.prepare('INSERT INTO run_intents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').run('run.w', 'prin.1', 'q', 'k', sha256Hex('f'), 'project.t', 'p', 'o', 't', 'WAITING_AGENT_APPROVAL', iso, iso);
    raw.prepare('INSERT INTO run_events VALUES (?,?,?,?,?)').run('run.w', 1, 'WAITING_AGENT_APPROVAL', iso, 'seed');
    raw.close();
    const l2 = L(p);
    assert.throws(() => l2.recoverUncertainRuns(['WAITING_AGENT_APPROVAL'], () => { throw new Error('no edge'); }, 'RESTART_UNCERTAIN', iso));
    assert.equal(l2.getRunForPrincipal('prin.1', 'run.w').lifecycleState, 'WAITING_AGENT_APPROVAL');
    assert.equal(l2.countEvents('run.w'), 1);
    const c = new DurableIntentCoordinator(l2, () => T0);
    assert.equal(c.recoverOnStartup(), 1);
    assert.equal(l2.getRunForPrincipal('prin.1', 'run.w').lifecycleState, 'UNKNOWN');
    assert.equal(c.recoverOnStartup(), 0);
    l2.close();
  });
});
describe('SW-033 test-owned SQLite handle hygiene', () => {
  it('after a failed assertion, closeTracked() releases every handle so the scratch directory is removable', () => {
    const sub = join(dir, 'hygiene-' + randomBytes(4).toString('hex'));
    mkdirSync(sub);
    const l = L(join(sub, 'a.db'));
    const raw = R(join(sub, 'a.db'));
    assert.throws(() => { raw.prepare('SELECT 1').get(); assert.equal(1, 2, 'simulated failing assertion'); });
    closeTracked(); // what the after() hook does; l and raw were never closed explicitly
    rmSync(sub, { recursive: true }); // would throw EBUSY/EPERM on Windows if any handle were still open
    assert.equal(existsSync(sub), false);
    assert.doesNotThrow(() => l.close(), 'SqliteLedger.close is idempotent');
  });
});