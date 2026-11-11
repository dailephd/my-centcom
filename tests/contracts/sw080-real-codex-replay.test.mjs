import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { resolve } from 'node:path';
import { replayDimensions, realAuditForFixture, sha } from '../fixtures/sw080ReplayChecks.mjs';

/** SW-080 Phase 1: the successful SW-079 real-Codex direct-MCP run as a deterministic replay fixture, with the five dimensions checked separately. No model, no Codex process. */
const ROOT = resolve(import.meta.dirname, '..', '..');
const F = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'sw080RealCodexMcpReplay.json'), 'utf8'));
const SCRATCH = path.join(ROOT, '.switchyard-dev', 'cache', 'sw080', 't'); fs.mkdirSync(SCRATCH, { recursive: true });
const clone = (x) => JSON.parse(JSON.stringify(x));
const audit = () => realAuditForFixture({ scratchRoot: SCRATCH, inventoryText: F.inventoryText });
const dims = (over = {}) => replayDimensions({ events: clone(F.codexEvents), audit: audit(), inventoryText: F.inventoryText, expected: F.expectedAnswer, ...over });

test('fixture: derived from the real SW-079 stream, direct MCP call, no tool_search in any event, controlled data only', () => {
  assert.equal(F.derivedFrom.directive, 'SW-079'); assert.equal(F.derivedFrom.outputProfile, 'codex-exec-jsonl-v1');
  assert.equal(F.toolCallObserved.toolSearchUsed, false); assert.equal(F.toolCallObserved.namespaceInProvider, 'mcp__centcom_project');
  assert.match(F.providerWireBodies, /^NOT_RETAINED/);
  assert.equal(F.codexEvents.some((e) => JSON.stringify(e).includes('tool_search')), false);
  assert.deepEqual(F.codexEvents.map((e) => e.type + (e.item ? '/' + e.item.type : '')), ['thread.started', 'turn.started', 'item.completed/agent_message', 'item.started/mcp_tool_call', 'item.completed/mcp_tool_call', 'item.completed/agent_message', 'turn.completed']);
  const started = F.codexEvents[3].item, done = F.codexEvents[4].item;
  assert.equal(started.id, done.id); assert.equal(done.server, 'centcom_project'); assert.equal(done.tool, 'read_project_text'); assert.equal(done.error, null);
  assert.equal(done.result.structured_content.provenance.protocol, 'my-centcom.project-read/1');
  assert.equal(JSON.stringify(F).includes('TOK-0868663391'), false, 'no real SW-079 token'); assert.equal(JSON.stringify(F).includes('clamp-93eb'), false);
});

test('historical SW-079 evidence is unchanged (when retained locally): digests recorded in the fixture still match the files', (t) => {
  const D = path.join(ROOT, '.switchyard-dev', 'cache', 'sw071', 'acceptance', 'sw079-model-run-beec0587');
  if (!fs.existsSync(D)) return t.skip('local evidence not present');
  for (const [f, d] of Object.entries(F.derivedFrom.historicalEvidenceSha256)) assert.equal(sha(fs.readFileSync(path.join(D, f))), d, f);
});

test('the genuine fixture passes every dimension independently', () => {
  const d = dims();
  assert.deepEqual(d.discovery, { offered: true, toolSearchInvolved: false });
  assert.deepEqual(d.execution, { dispatched: true, completed: true, argumentsOk: true });
  assert.deepEqual({ v: d.reading.auditVerdict, n: d.reading.allowedReads, m: d.reading.resultMatchesFile }, { v: 'TOOL_PROVEN', n: 1, m: true });
  assert.deepEqual(d.response, { finalMessage: true, turnCompleted: true }); assert.equal(d.answer.correct, true);
});

test('the real audit record shapes (SERVER_START, TOOL_CALL) equal the shapes recorded in SW-079', () => {
  const a = audit(); const recs = a.auditText.trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(Object.keys(recs[0]), F.auditRecordKeysInOrder.SERVER_START); assert.deepEqual(Object.keys(recs[1]), F.auditRecordKeysInOrder.TOOL_CALL);
});

test('discovery failure (the SW-078 shape: tool_search, no project tool offered) is distinguished from every other dimension', () => {
  const ev = clone(F.codexEvents); ev.splice(3, 2); // no tool call reaches the adapter
  const d = replayDimensions({ events: ev, stderrLines: ['ERROR codex_core::tools::router: unsupported call: tool_searchtool_search_tool'], offeredTools: [], inventoryText: F.inventoryText, expected: F.expectedAnswer, audit: { capabilityId: 'cap.none', auditText: '' } });
  assert.equal(d.discovery.offered, false); assert.equal(d.discovery.toolSearchInvolved, true); assert.equal(d.execution.dispatched, false); assert.notEqual(d.reading.auditVerdict, 'TOOL_PROVEN');
  assert.equal(d.response.finalMessage, true, 'a fluent model reply is a separate dimension'); assert.equal(d.answer.correct, true, 'a correct-looking answer must not count as reading: see reading.auditVerdict');
});

test('execution failure: dispatched but the tool result is an error => execution.completed false while discovery still passes', () => {
  const ev = clone(F.codexEvents); ev[4].item.status = 'failed'; ev[4].item.error = { message: 'denied' }; ev[4].item.result = null;
  const d = dims({ events: ev }); assert.equal(d.discovery.offered, true); assert.equal(d.execution.dispatched, true); assert.equal(d.execution.completed, false); assert.equal(d.reading.resultMatchesFile, false);
});

test('reading failure: a missing audit, differing bytes or a tampered digest is NOT a proven read even if the answer is right', () => {
  assert.equal(dims({ audit: { capabilityId: 'cap.x', auditText: '' } }).reading.auditVerdict, 'NOT_PROVEN_NO_TOOL_READ');
  const ev = clone(F.codexEvents); ev[4].item.result.structured_content.text = ev[4].item.result.structured_content.text.replace('900', '901');
  const d = dims({ events: ev }); assert.equal(d.reading.resultMatchesFile, false); assert.equal(d.answer.correct, true);
  const tampered = audit(); const bad = tampered.auditText.replace(/"fileSha256":"[0-9a-f]{64}"/, '"fileSha256":"' + '0'.repeat(64) + '"');
  assert.notEqual(replayDimensions({ events: clone(F.codexEvents), audit: { capabilityId: tampered.capabilityId, auditText: bad }, inventoryText: F.inventoryText, expected: F.expectedAnswer }).reading.auditVerdict, 'TOOL_PROVEN');
});

test('response and answer failures are separate: no final message; wrong answer with a verified read', () => {
  const noMsg = clone(F.codexEvents).filter((e, i) => i !== 5);
  const r = dims({ events: noMsg }); assert.equal(r.response.finalMessage, true, 'the earlier planning message is still a message'); assert.equal(r.answer.correct, false); assert.equal(r.reading.auditVerdict, 'TOOL_PROVEN'); assert.equal(r.execution.completed, true);
  const wrong = clone(F.codexEvents); wrong[5].item.text = 'widget-aa11, 120, TOK-TEST-0001';
  const w = dims({ events: wrong }); assert.equal(w.response.finalMessage, true); assert.equal(w.answer.correct, false); assert.equal(w.reading.auditVerdict, 'TOOL_PROVEN');
});

test('wrong tool, server or arguments are not the authorized capability', () => {
  for (const mut of [(i) => { i.tool = 'exec_command'; }, (i) => { i.server = 'other_server'; }, (i) => { i.arguments = { path: 'inventory.txt', root: 'C:/' }; }]) {
    const ev = clone(F.codexEvents); mut(ev[3].item); mut(ev[4].item);
    const d = dims({ events: ev }); assert.equal(d.execution.dispatched && d.execution.argumentsOk, false);
  }
});
