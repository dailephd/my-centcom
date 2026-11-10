import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from '../fixtures/sw088MxcHarness.mjs';
import { TrustedCliConsent } from '../../apps/daemon/dist/projects/trustedCliConsent.js';
import { modelExecutionPolicy } from '../../apps/daemon/dist/runtime/modelExecutionPolicy.js';
import { CodingCaptureRunRequestV1Schema, TrustedCliConsentRequestSchema } from '../../packages/contracts/dist/index.js';

test('trusted consent is distinct, scoped, audited, expiring, revocable and stale after restart or CLI change', async () => {
  const f = fixture();
  try {
    let now = Date.now(); const c = new TrustedCliConsent(f.ledger, () => now);
    const t = { principalId: 'prin.sw088', origin: 'chrome-extension://' + 'a'.repeat(32), projectId: 'project.sw088', pluginId: 'plugin.codex', operationId: 'op.proposal' };
    f.ledger.insertProvisionedOperation({ pluginId: t.pluginId, operationId: t.operationId, profileId: 'codex-exec-mock-provider-mcp-stdin', executablePath: 'synthetic.exe', executableSha256: 'a'.repeat(64), codeInputs: [], codeInputsSha256: null, manifestFingerprint: 'b'.repeat(64), createdAt: new Date(now).toISOString() }, new Date(now).toISOString());
    assert.equal(c.status(t).enabled, false);
    assert.throws(() => c.decide(t, 'accept', '0'.repeat(64), 'trusted-cli-proposal-v1'), /MISMATCH/);
    const s = c.status(t); c.decide(t, 'accept', s.challenge, s.warningVersion);
    assert.equal(c.status(t).enabled, true);
    assert.equal(c.status({ ...t, origin: 'chrome-extension://' + 'b'.repeat(32) }).enabled, false);
    assert.throws(() => c.status({ ...t, projectId: 'other.project' }));
    const runId = 'run.trusted.consent'; f.ledger.reserveIntent({ runId, principalId: t.principalId, projectId: t.projectId, pluginId: t.pluginId, operationId: t.operationId, requestId: 'req.trust', idempotencyKey: 'idem.trust', fingerprint: 'c'.repeat(64), promptText: 'synthetic', states: [{ state: 'QUEUED', reason: 'TEST' }], nowIso: new Date(now).toISOString() });
    c.bind(t, runId); assert.equal(c.authorize(runId), true);
    assert.equal(new TrustedCliConsent(f.ledger, () => now).authorize(runId), false);
    const active = c.status(t); c.decide(t, 'revoke', active.challenge, active.warningVersion); assert.equal(c.authorize(runId), false);
    assert.throws(() => c.decide(t, 'accept', s.challenge, s.warningVersion), /MISMATCH/); const revoked = c.status(t); c.decide(t, 'accept', revoked.challenge, revoked.warningVersion); assert.equal(c.authorize(runId), false, 'new consent cannot revive an old bound run');
    const beforeExpiry = c.status(t); now += 600001; assert.throws(() => c.decide(t, 'accept', beforeExpiry.challenge, beforeExpiry.warningVersion), /MISMATCH/); assert.equal(c.status(t).enabled, false);
    assert.equal(f.ledger.verifyCodingChain().ok, true);
    f.ledger.disableProvisionedOperation(t.pluginId, t.operationId, 'CHANGED', new Date(now).toISOString());
    assert.throws(() => c.status(t));
    assert.equal(modelExecutionPolicy().readiness.ready, false);
    assert.equal(modelExecutionPolicy('TRUSTED_LOCAL_CLI_PROPOSAL_ONLY').isolation, 'NOT_ISOLATED');
    assert.throws(() => modelExecutionPolicy('bypass'));
    assert.equal(TrustedCliConsentRequestSchema.safeParse({ schemaVersion: 1, ...t, action: 'accept', consent: true }).success, false);
    assert.equal(CodingCaptureRunRequestV1Schema.safeParse({ schemaVersion: 1, projectId: t.projectId, pluginId: t.pluginId, operationId: t.operationId, consent: true }).success, false);
  } finally { await f.close(); }
});
