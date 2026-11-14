import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GatewayInputs, GatewayOutputs, GATEWAY_LIMITS } from '../dist/gateway.js';

test('RSP-001 eight strict versioned gateway contracts and bounds', () => {
  assert.deepEqual(Object.keys(GatewayInputs), ['catalog','read_documentation','check_read_access','run_read','run_action','get_run','read_result','cancel_run']);
  const examples = {
    check_read_access: { schemaVersion: 1, tool_id: 'plugin.fixture', project_id: 'project.fixture', operation_id: 'op.read' },
    catalog: { schemaVersion: 1 }, read_documentation: { schemaVersion: 1, tool_id: 'plugin.fixture' },
    run_read: { schemaVersion: 1, tool_id: 'plugin.fixture', project_id: 'project.fixture', operation_id: 'op.read', arguments: { query: 'bounded' }, request_id: 'req.fixture' },
    run_action: { schemaVersion: 1, tool_id: 'plugin.fixture', project_id: 'project.fixture', operation_id: 'op.action', arguments: {}, request_id: 'req.fixture' },
    get_run: { schemaVersion: 1, run_id: 'run.fixture' }, read_result: { schemaVersion: 1, run_id: 'run.fixture' }, cancel_run: { schemaVersion: 1, run_id: 'run.fixture' },
  };
  for (const [name,input] of Object.entries(examples)) {
    const schema = GatewayInputs[name as keyof typeof GatewayInputs];
    assert.ok(schema.safeParse(input).success);
    assert.ok(!schema.safeParse({ ...input, env: { SECRET: 'not permitted' } }).success);
    assert.ok(!schema.safeParse({ ...input, schemaVersion: 2 }).success);
    assert.ok(!GatewayOutputs[name as keyof typeof GatewayOutputs].safeParse({ schemaVersion: 1, data: {} }).success);
  }
  assert.ok(GatewayInputs.catalog.safeParse({ schemaVersion: 1, limit: 50, cursor: 'x'.repeat(1024) }).success);
  for (const over of [{ limit: 51 }, { limit: 0 }, { cursor: 'x'.repeat(1025) }, { project_id: 'C:\\private' }]) assert.ok(!GatewayInputs.catalog.safeParse({ schemaVersion: 1, ...over }).success);
  assert.ok(!GatewayInputs.run_read.safeParse({ ...examples.run_read, arguments: { nested: { shell: 'evil' } } }).success);
  assert.equal(GATEWAY_LIMITS.documentationBytes,16384);
});
