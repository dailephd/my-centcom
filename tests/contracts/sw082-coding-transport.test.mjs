import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { SqliteLedger, sha256Hex } from '../../apps/daemon/dist/storage/sqliteLedger.js';
import { CodingActionRequestV1Schema } from '../../packages/contracts/dist/index.js';
import { CodingWorkflowService } from '../../apps/daemon/dist/runs/codingWorkflowService.js';
import { CodingAuthority } from '../../apps/daemon/dist/projects/codingAuthority.js';
const root = path.resolve('.');
test('coding transport accepts exact proposal identities, never executable or command authority', () => {
  const valid = { schemaVersion: 1, proposalId: 'prop.' + 'A'.repeat(24), digest: 'a'.repeat(64), action: 'test' };
  assert.equal(CodingActionRequestV1Schema.safeParse(valid).success, true);
  for (const extra of [{ command: 'node evil.js' }, { executable: 'powershell.exe' }, { args: ['-c', 'evil'] }, { profileId: 'unreviewed' }, { projectId: 'foreign' }]) assert.equal(CodingActionRequestV1Schema.safeParse({ ...valid, ...extra }).success, false);
  for (const action of ['shell', 'apply_patch', 'test;evil', 'TEST']) assert.equal(CodingActionRequestV1Schema.safeParse({ ...valid, action }).success, false);
});
test('coding dispatch reservations survive a crash; immutable replay and production TEST fail closed', async () => {
  const dir = path.join(root, '.switchyard-dev/cache/sw082', 'ledger-' + crypto.randomBytes(5).toString('hex')); fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'ledger.db'); let ledger = new SqliteLedger(file); const now = new Date().toISOString(); const origin = 'chrome-extension://' + 'a'.repeat(32);
  try {
    ledger.insertProject('project.t', dir, now);
    ledger.insertChallenge('chal.t', origin, sha256Hex('code'), new Date(Date.now() + 60000).toISOString());
    assert.equal(ledger.redeemPairing({ challengeId: 'chal.t', origin, codeSha256: sha256Hex('code'), nowMs: Date.now(), principalId: 'prin.t', tokenSha256: sha256Hex('token'), tokenExpiresAtIso: new Date(Date.now() + 60000).toISOString() }), 'OK');
    ledger.reserveIntent({ runId: 'run.t', principalId: 'prin.t', requestId: 'req.t', idempotencyKey: 'idem.t', fingerprint: sha256Hex('input'), projectId: 'project.t', pluginId: 'plugin.t', operationId: 'op.t', promptText: 'input', states: [{ state: 'CREATED', reason: 'TEST' }], nowIso: now });
    ledger.insertCodingProposal({ proposalId: 'prop.' + 'A'.repeat(24), runId: 'run.t', projectId: 'project.t', principalId: 'prin.t', digest: sha256Hex('proposal'), baseHead: 'a'.repeat(40), canonicalJson: '{}', effectJson: '{}', createdAtIso: now });
    const digest = sha256Hex('proposal');
    assert.equal(ledger.reserveCodingAction('prop.' + 'A'.repeat(24), 'apply', digest, now), 'NEW');
    ledger.close(); ledger = new SqliteLedger(file);
    assert.equal(ledger.reserveCodingAction('prop.' + 'A'.repeat(24), 'apply', digest, now), 'EXISTING');
    assert.equal(ledger.readCodingActions('prop.' + 'A'.repeat(24))[0].result, null, 'a lost mutation response stays uncertain; no second dispatch');
    assert.equal(ledger.reserveCodingAction('prop.' + 'A'.repeat(24), 'apply', sha256Hex('altered'), now), 'CONFLICT');
    ledger.finishCodingAction('prop.' + 'A'.repeat(24), 'apply', { ok: true, state: 'APPLIED' });
    ledger.finishCodingAction('prop.' + 'A'.repeat(24), 'apply', { ok: false });
    assert.deepEqual(ledger.readCodingActions('prop.' + 'A'.repeat(24))[0].result, { ok: true, state: 'APPLIED' });
    const raw = new DatabaseSync(file);
    try { assert.throws(() => raw.exec("UPDATE coding_actions SET result_json='{}'"), /IMMUTABLE/); assert.throws(() => raw.exec('DELETE FROM coding_actions'), /RETAINED/); } finally { raw.close(); }
    ledger.transitionCodingProposal('prop.' + 'A'.repeat(24), ['SUBMITTED'], 'APPLIED', now);
    const authority = new CodingAuthority({ ledger }); let launched = false;
    const service = new CodingWorkflowService({ ledger, authority, git: {}, tests: { run: async () => { launched = true; throw new Error('must not run'); } }, workspacesRoot: dir, journalsRoot: dir, testTempRoot: dir });
    assert.equal(service.authorizeTest({ principalId: 'prin.t', proposalId: 'prop.' + 'A'.repeat(24), profileId: 'node-test-v1' }).code, 'TEST_BOUNDARY_UNVERIFIED');
    assert.equal(ledger.findCodingGrants('prin.t', 'project.t', 'run.t', 'TEST').length, 0);
    // Even a trusted caller accidentally supplying a TEST grant cannot bypass the independent execution gate.
    const granted = authority.grant({ principalId: 'prin.t', projectId: 'project.t', runId: 'run.t', operation: 'TEST', scope: { proposalId: 'prop.' + 'A'.repeat(24), profileId: 'node-test-v1' }, lifetimeMs: 60000 });
    assert.equal(granted.ok, true);
    assert.equal((await service.test({ principalId: 'prin.t', proposalId: 'prop.' + 'A'.repeat(24), profileId: 'node-test-v1', expectedMinTests: 1 })).code, 'TEST_BOUNDARY_UNVERIFIED');
    assert.equal(launched, false); assert.ok(ledger.readCodingEvents({ subjectId: 'prop.' + 'A'.repeat(24) }).some((e) => e.event === 'TEST_BOUNDARY_UNVERIFIED' && e.decision === 'DENIED'));
  } finally { ledger.close(); }
});
test('observed real Codex replay preserves direct read/propose dispatch and tool-result call relationships', () => {
  const wire = JSON.parse(fs.readFileSync(path.join(root, 'tests/fixtures/sw082-codex-proposal-replay.json'), 'utf8'));
  assert.equal(wire.requests.length, 3);
  const calls = wire.responses.flatMap((r) => r.events).filter((e) => e.item?.type === 'function_call').map((e) => e.item);
  assert.equal(calls.length, 2); assert.match(calls[0].name, /read_project_text$/); assert.match(calls[1].name, /propose_change$/);
  const outputs = wire.requests.flatMap((r) => r.body.input).filter((i) => i.type === 'function_call_output');
  for (const call of calls) assert.ok(outputs.some((o) => o.call_id === call.call_id));
  assert.ok(outputs.some((o) => String(o.output).includes('a - b'))); assert.ok(outputs.some((o) => String(o.output).includes('proposal')));
  assert.ok(!wire.responses.flatMap((r) => r.events).some((e) => /tool_search/.test(e.item?.type ?? '')));
  assert.ok(wire.inventory.every((t) => !/exec|shell|apply_patch|image|agent/.test(t.name)));
});
