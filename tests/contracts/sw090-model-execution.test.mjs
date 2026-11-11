import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { modelExecutionReadiness } from '../../apps/daemon/dist/runtime/modelExecutionPolicy.js';
import { PRODUCTION_PROFILES } from '../../apps/daemon/dist/runtime/provisionedExecution.js';

test('MODEL_EXECUTION cannot inherit TEST readiness or accept a caller override', () => {
  const gate = modelExecutionReadiness();
  assert.equal(gate.ready, false);
  assert.equal(gate.code, 'MODEL_BOUNDARY_UNVERIFIED');
  assert.ok(gate.reasons.includes('NATIVE_CAPABILITY_AUTHORITY_UNIDENTIFIED'));
  gate.reasons.length = 0;
  assert.equal(modelExecutionReadiness().reasons.length, 3, 'mutation of a returned diagnostic cannot change authority');
});

test('every real production MCP profile is gated at both preparation and invocation before legacy dispatch', () => {
  assert.ok(Object.values(PRODUCTION_PROFILES).some(p => p.projectReadMcp));
  for (const p of Object.values(PRODUCTION_PROFILES).filter(p => p.projectReadMcp)) assert.notEqual(p.scriptedModelOnly, true);
  const source = fs.readFileSync(new URL('../../apps/daemon/src/runtime/provisionedExecution.ts', import.meta.url), 'utf8');
  const prepare = source.slice(source.indexOf('prepare: async (runId:'), source.indexOf('invoke: async (request:'));
  const invoke = source.slice(source.indexOf('invoke: async (request:'), source.indexOf('}) as typeof baseDriver'));
  for (const [body, dispatch] of [[prepare, 'baseDriver.prepare('], [invoke, 'baseDriver.invoke(']]) {
    assert.ok(body.indexOf('modelExecutionReadiness().code') >= 0);
    assert.ok(body.indexOf('modelExecutionReadiness().code') < body.indexOf(dispatch));
    assert.match(body, /profile\.projectReadMcp && !profile\.scriptedModelOnly/);
  }
});
