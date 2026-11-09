import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, rmSync, existsSync, writeFileSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger, sha256Hex } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { CodingAuthority, CODING_OPERATIONS, CODING_EFFECT } from '../../apps/daemon/dist/projects/codingAuthority.js';

/** SW-080 Phase 2: six distinct, scoped, revocable, audited operation authorities. No model, no process. */
const BASE = resolve('.switchyard-dev/cache/sw080/authority');
const ORIGIN = 'chrome-extension://' + 'a'.repeat(32);
let dir; let clock; const handles = [];
const now = () => clock;
const PA = 'prop.' + 'A'.repeat(20); const PB = 'prop.' + 'B'.repeat(20);
const DA = sha256Hex('A'); const DB = sha256Hex('B');

before(() => { mkdirSync(BASE, { recursive: true }); dir = join(BASE, 'a-' + randomBytes(5).toString('hex')); mkdirSync(join(dir, 'proj'), { recursive: true }); writeFileSync(join(dir, '.sw080-owner'), 'owned by sw080-coding-authority.test.mjs\n'); });
after(() => { for (const h of handles.splice(0)) { try { h.close(); } catch { /* closed */ } } if (dir && existsSync(join(dir, '.sw080-owner'))) rmSync(dir, { recursive: true, force: true }); });

function fixture(name = 'l.db') {
  clock = Date.parse('2026-11-09T12:00:00.000Z');
  const file = join(dir, randomBytes(3).toString('hex') + '-' + name); const ledger = new SqliteLedger(file); handles.push(ledger);
  const root = realpathSync.native(join(dir, 'proj'));
  ledger.insertProject('project.t', root, new Date(clock).toISOString());
  for (const [n, p] of [['1', 'prin.1'], ['2', 'prin.2']]) {
    ledger.insertChallenge('chal.' + n, ORIGIN, sha256Hex('C' + n), new Date(clock + 120000).toISOString());
    assert.equal(ledger.redeemPairing({ challengeId: 'chal.' + n, origin: ORIGIN, codeSha256: sha256Hex('C' + n), nowMs: clock, principalId: p, tokenSha256: sha256Hex('T' + n), tokenExpiresAtIso: new Date(clock + 86400000).toISOString() }), 'OK');
  }
  const run = (runId, principalId = 'prin.1') => assert.equal(ledger.reserveIntent({ runId, principalId, requestId: 'req.' + runId, idempotencyKey: 'idem.' + runId, fingerprint: sha256Hex(runId), projectId: 'project.t', pluginId: 'plugin.x', operationId: 'op.x', promptText: 'p', states: [{ state: 'CREATED', reason: 'T' }, { state: 'COMPLETED', reason: 'T' }], nowIso: new Date(clock).toISOString() }).kind, 'CREATED');
  run('run.one'); run('run.other', 'prin.2');
  return { ledger, file, auth: new CodingAuthority({ ledger, now }), run };
}
const G = (auth, operation, scope, over = {}) => auth.grant({ principalId: 'prin.1', projectId: 'project.t', runId: 'run.one', operation, scope, lifetimeMs: 60_000, ...over });
const Q = (auth, operation, scope, over = {}) => auth.authorize({ principalId: 'prin.1', projectId: 'project.t', runId: 'run.one', operation, scope, ...over });
const SCOPES = { INSPECT: {}, PROPOSE: {}, GIT_READ: {}, APPLY: { proposalId: PA, digest: DA }, TEST: { proposalId: PA, profileId: 'node-test-v1' }, COMMIT: { proposalId: PA, digest: DA } };

describe('SW-080 coding authority', () => {
  it('there are exactly six operations, each with its own effect class', () => {
    assert.deepEqual([...CODING_OPERATIONS], ['INSPECT', 'PROPOSE', 'APPLY', 'TEST', 'GIT_READ', 'COMMIT']);
    assert.deepEqual(CODING_EFFECT, { INSPECT: 'read', PROPOSE: 'propose', APPLY: 'write_project', TEST: 'execute', GIT_READ: 'read', COMMIT: 'git_commit' });
  });

  it('a grant for one operation never implies any other (all 36 pairings)', () => {
    for (const held of CODING_OPERATIONS) {
      const { auth } = fixture();
      assert.equal(G(auth, held, SCOPES[held]).ok, true, held);
      for (const asked of CODING_OPERATIONS) {
        const r = Q(auth, asked, SCOPES[asked]);
        if (asked === held) assert.equal(r.ok, true, `${held} admits itself`); else assert.deepEqual({ ok: r.ok, code: r.code }, { ok: false, code: 'NO_GRANT' }, `${held} must not imply ${asked}`);
      }
    }
  });

  it('inspection plus proposal still cannot apply, test or commit', () => {
    const { auth } = fixture(); G(auth, 'INSPECT', {}); G(auth, 'PROPOSE', {});
    for (const op of ['APPLY', 'TEST', 'COMMIT']) assert.equal(Q(auth, op, SCOPES[op]).code, 'NO_GRANT');
  });

  it('APPLY is bound to one proposal and digest, is single use, and a replay is refused', () => {
    const { auth } = fixture(); assert.equal(G(auth, 'APPLY', { proposalId: PA, digest: DA }).ok, true);
    assert.equal(Q(auth, 'APPLY', { proposalId: PB, digest: DB }).code, 'SCOPE_MISMATCH');
    assert.equal(Q(auth, 'APPLY', { proposalId: PA, digest: DB }).code, 'SCOPE_MISMATCH', 'a changed digest is a different proposal');
    const first = Q(auth, 'APPLY', { proposalId: PA, digest: DA }); assert.deepEqual({ ok: first.ok, consumed: first.consumed }, { ok: true, consumed: true });
    assert.equal(Q(auth, 'APPLY', { proposalId: PA, digest: DA }).code, 'GRANT_CONSUMED');
  });

  it('TEST is bound to a proposal and ONE reviewed profile id', () => {
    const { auth } = fixture(); G(auth, 'TEST', { proposalId: PA, profileId: 'node-test-v1' });
    assert.equal(Q(auth, 'TEST', { proposalId: PA, profileId: 'shell-any' }).code, 'SCOPE_MISMATCH');
    assert.equal(Q(auth, 'TEST', { proposalId: PB, profileId: 'node-test-v1' }).code, 'SCOPE_MISMATCH');
    assert.equal(Q(auth, 'TEST', SCOPES.TEST).ok, true);
  });

  it('scope must be exactly the shape of the operation (no missing, extra or malformed keys)', () => {
    const { auth } = fixture();
    for (const [op, s] of [['APPLY', {}], ['APPLY', { proposalId: PA }], ['APPLY', { proposalId: PA, digest: DA, extra: 'x' }], ['APPLY', { proposalId: 'x', digest: DA }], ['APPLY', { proposalId: PA, digest: 'zz' }], ['INSPECT', { proposalId: PA }], ['TEST', { proposalId: PA, profileId: 'Bad Profile;calc' }]]) {
      assert.equal(G(auth, op, s).code, 'SCOPE_INVALID', JSON.stringify([op, s]));
    }
    assert.equal(Q(auth, 'APPLY', { proposalId: PA }).code, 'SCOPE_INVALID');
  });

  it('lifetimes are bounded per operation; expiry denies at the clock', () => {
    const { auth } = fixture();
    assert.equal(G(auth, 'APPLY', SCOPES.APPLY, { lifetimeMs: 11 * 60_000 }).code, 'LIFETIME_INVALID');
    assert.equal(G(auth, 'INSPECT', {}, { lifetimeMs: 999 }).code, 'LIFETIME_INVALID');
    assert.equal(G(auth, 'INSPECT', {}, { lifetimeMs: 16 * 60_000 }).code, 'LIFETIME_INVALID');
    G(auth, 'GIT_READ', {}, { lifetimeMs: 5_000 });
    assert.equal(Q(auth, 'GIT_READ', {}).ok, true);
    clock += 5_000; assert.equal(Q(auth, 'GIT_READ', {}).code, 'GRANT_EXPIRED');
  });

  it('revocation takes effect at the next decision; revokeRun revokes everything for the run', () => {
    const { auth } = fixture(); const g = G(auth, 'TEST', SCOPES.TEST); G(auth, 'INSPECT', {});
    assert.equal(auth.revoke(g.grantId), true); assert.equal(auth.revoke(g.grantId), false);
    assert.equal(Q(auth, 'TEST', SCOPES.TEST).code, 'GRANT_REVOKED');
    assert.equal(Q(auth, 'INSPECT', {}).ok, true);
    assert.equal(auth.revokeRun('run.one') >= 1, true); assert.equal(Q(auth, 'INSPECT', {}).code, 'GRANT_REVOKED');
  });

  it('runs belong to their principal: another principal cannot be granted authority over the run or use it; unknown runs/projects/principals are refused', () => {
    const { auth, ledger } = fixture();
    assert.equal(auth.grant({ principalId: 'prin.2', projectId: 'project.t', runId: 'run.one', operation: 'INSPECT', lifetimeMs: 5000 }).code, 'RUN_NOT_OWNED');
    assert.equal(auth.grant({ principalId: 'prin.1', projectId: 'project.t', runId: 'run.nope', operation: 'INSPECT', lifetimeMs: 5000 }).code, 'RUN_UNKNOWN');
    assert.equal(auth.grant({ principalId: 'prin.1', projectId: 'project.zz', runId: 'run.one', operation: 'INSPECT', lifetimeMs: 5000 }).code, 'PROJECT_UNKNOWN');
    assert.equal(auth.grant({ principalId: 'prin.1', projectId: 'project.t', runId: 'run.one', operation: 'EVERYTHING', lifetimeMs: 5000 }).code, 'OPERATION_INVALID');
    G(auth, 'INSPECT', {});
    assert.equal(auth.authorize({ principalId: 'prin.2', projectId: 'project.t', runId: 'run.one', operation: 'INSPECT' }).code, 'RUN_NOT_OWNED');
    assert.equal(ledger.disablePrincipal('prin.1'), true); assert.equal(Q(auth, 'INSPECT', {}).code, 'PRINCIPAL_DISABLED');
  });

  it('a project root that is no longer valid denies', () => {
    const { auth, ledger } = fixture(); G(auth, 'INSPECT', {});
    ledger.insertProject('project.gone', join(dir, 'does-not-exist'), new Date(clock).toISOString());
    const g = auth.grant({ principalId: 'prin.1', projectId: 'project.gone', runId: 'run.one', operation: 'INSPECT', lifetimeMs: 5000 });
    assert.equal(g.ok, true);
    assert.equal(auth.authorize({ principalId: 'prin.1', projectId: 'project.gone', runId: 'run.one', operation: 'INSPECT' }).code, 'PROJECT_ROOT_INVALID');
  });

  it('database constraints independently refuse an APPLY or COMMIT grant that is not single use and an effect class that does not match the operation', () => {
    const { ledger } = fixture();
    const base = { grantId: 'cgrant.x1', principalId: 'prin.1', projectId: 'project.t', runId: 'run.one', scopeJson: '{}', createdAtIso: 'a', expiresAtIso: 'b' };
    assert.throws(() => ledger.insertCodingGrant({ ...base, operation: 'APPLY', effectClass: 'write_project', singleUse: false }));
    assert.throws(() => ledger.insertCodingGrant({ ...base, operation: 'COMMIT', effectClass: 'git_commit', singleUse: false }));
    assert.throws(() => ledger.insertCodingGrant({ ...base, operation: 'TEST', effectClass: 'read', singleUse: false }));
    assert.throws(() => ledger.insertCodingGrant({ ...base, operation: 'INSPECT', effectClass: 'write_project', singleUse: false }));
  });

  it('every decision leaves hash-chained evidence; the chain verifies, cannot be edited or deleted, and detects tampering', () => {
    const { auth, ledger } = fixture('chain.db');
    G(auth, 'APPLY', SCOPES.APPLY); Q(auth, 'APPLY', SCOPES.APPLY); Q(auth, 'APPLY', SCOPES.APPLY); Q(auth, 'COMMIT', SCOPES.COMMIT);
    const ev = ledger.readCodingEvents({ runId: 'run.one' });
    assert.deepEqual(ev.map((e) => e.event + ':' + e.decision), ['GRANT_ISSUED:ALLOWED', 'AUTHORIZE:ALLOWED', 'AUTHORIZE:DENIED', 'AUTHORIZE:DENIED']);
    assert.equal(ledger.verifyCodingChain().ok, true);
    assert.equal(JSON.stringify(ev).includes(DA), false, 'evidence is content-free: no digest of a proposal and no path');
  });
});

describe('SW-080 coding authority evidence storage', () => {
  it('UPDATE and DELETE of coding_events and DELETE of proposals are aborted by triggers; proposals are immutable except status', () => {
    const { auth, ledger, file } = fixture('raw.db'); G(auth, 'INSPECT', {});
    ledger.insertCodingProposal({ proposalId: PA, runId: 'run.one', projectId: 'project.t', principalId: 'prin.1', digest: DA, baseHead: 'abcdef1234', canonicalJson: '{}', effectJson: '{}', createdAtIso: 'now' });
    assert.equal(ledger.insertCodingProposal({ proposalId: 'prop.' + 'C'.repeat(20), runId: 'run.one', projectId: 'project.t', principalId: 'prin.1', digest: DA, baseHead: 'abcdef1234', canonicalJson: '{}', effectJson: '{}', createdAtIso: 'now' }), 'DUPLICATE', 'same run + digest = replay');
    handles.splice(handles.indexOf(ledger), 1); ledger.close();
    const raw = new DatabaseSync(file); handles.push(raw);
    assert.throws(() => raw.exec("UPDATE coding_events SET event = 'X'"), /CODING_EVENT_APPEND_ONLY/);
    assert.throws(() => raw.exec('DELETE FROM coding_events'), /CODING_EVENT_APPEND_ONLY/);
    assert.throws(() => raw.exec('DELETE FROM coding_proposals'), /PROPOSAL_RETAINED/);
    assert.throws(() => raw.exec("UPDATE coding_proposals SET canonical_json = '{\"x\":1}'"), /PROPOSAL_IMMUTABLE/);
    assert.throws(() => raw.exec("UPDATE coding_proposals SET digest = '" + 'f'.repeat(64) + "'"), /PROPOSAL_IMMUTABLE/);
    raw.exec("UPDATE coding_proposals SET status = 'APPROVED'");
    // simulate an attacker who disables triggers and edits a row: the chain no longer verifies
    raw.exec('DROP TRIGGER coding_events_no_update'); raw.exec("UPDATE coding_events SET decision = 'DENIED' WHERE seq = 1"); raw.close(); handles.splice(handles.indexOf(raw), 1);
    const again = new SqliteLedger(file); handles.push(again);
    assert.deepEqual({ ok: again.verifyCodingChain().ok, at: again.verifyCodingChain().brokenAtSeq }, { ok: false, at: 1 });
  });

  it('proposal status moves only by compare-and-set from an expected state', () => {
    const { ledger } = fixture('cas.db');
    ledger.insertCodingProposal({ proposalId: PA, runId: 'run.one', projectId: 'project.t', principalId: 'prin.1', digest: DA, baseHead: 'abcdef1234', canonicalJson: '{}', effectJson: '{}', createdAtIso: 'now' });
    assert.equal(ledger.transitionCodingProposal(PA, ['SUBMITTED'], 'APPROVED', 't1'), true);
    assert.equal(ledger.transitionCodingProposal(PA, ['SUBMITTED'], 'APPROVED', 't2'), false, 'a replayed approval changes nothing');
    assert.equal(ledger.transitionCodingProposal(PA, ['APPROVED'], 'APPLYING', 't3'), true);
    assert.equal(ledger.getCodingProposal(PA).status, 'APPLYING');
  });
});
