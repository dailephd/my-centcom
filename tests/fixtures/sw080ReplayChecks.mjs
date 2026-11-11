import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createProjectReadService, assessProjectReadAudit } from '../../apps/daemon/dist/context/projectReadService.js';
import { MCP_TOOL_DEFINITIONS } from '../../apps/daemon/dist/transports/mcp/localProjectReadServer.js';

/**
 * SW-080 replay checks (test-tree helper; owns no product behaviour). Separates FIVE dimensions of a recorded real-Codex MCP run so that a failure in one can never be reported as
 * another: discovery (was the tool offered, was tool_search involved), execution (did Codex dispatch the call and receive a completed result), reading (does the independent audit
 * chain prove the file bytes were served), response (did the model produce a final message in a completed turn) and answer (does the text match ground truth computed WITHOUT the model).
 */
export const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

/** Runs the REAL project-read service on a disposable directory holding the fixture inventory and returns its genuine audit chain text + capability id. */
export function realAuditForFixture({ scratchRoot, inventoryText, readPath = 'inventory.txt' }) {
  const dir = path.join(scratchRoot, 'replay-' + crypto.randomBytes(4).toString('hex'));
  const view = path.join(dir, 'view'); fs.mkdirSync(view, { recursive: true });
  fs.writeFileSync(path.join(view, 'inventory.txt'), inventoryText);
  const capabilityId = 'cap.' + crypto.randomBytes(18).toString('base64url');
  const now = Date.now();
  const cap = { protocol: 'my-centcom.project-read/1', capabilityId, projectId: 'project.replay', runId: 'run.replay', grantId: 'grant.replay', canonicalRoot: fs.realpathSync.native(view),
    issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 600000).toISOString(), tools: ['list_project_entries', 'read_project_text', 'get_project_file_metadata'], auditRequired: true,
    limits: { maxFileBytes: 1048576, maxReadBytes: 32768, maxListEntries: 200, maxRequests: 200, maxTotalResponseBytes: 524288 } };
  const capPath = path.join(dir, 'cap.json'); fs.writeFileSync(capPath, JSON.stringify(cap));
  const auditPath = path.join(dir, 'audit.jsonl');
  const svc = createProjectReadService({ capabilityPath: capPath, auditPath });
  if (!svc.ok) throw new Error('service ' + svc.code);
  const r = svc.value.call('read_project_text', { path: readPath });
  svc.value.stop();
  return { capabilityId, auditText: fs.readFileSync(auditPath, 'utf8'), readOk: r.ok };
}

export function replayDimensions({ events, stderrLines = [], offeredTools = MCP_TOOL_DEFINITIONS.map((t) => t.name), audit, inventoryText, expected, authorizedTool = 'read_project_text', server = 'centcom_project' }) {
  const all = events.map((e) => JSON.stringify(e)).concat(stderrLines);
  const toolSearch = all.some((l) => /tool_search/.test(l));
  const discovery = { offered: offeredTools.includes(authorizedTool), toolSearchInvolved: toolSearch };
  const started = events.find((e) => e.type === 'item.started' && e.item?.type === 'mcp_tool_call');
  const done = events.find((e) => e.type === 'item.completed' && e.item?.type === 'mcp_tool_call' && e.item.id === started?.item?.id);
  const execution = { dispatched: !!started && started.item.server === server && started.item.tool === authorizedTool, completed: !!done && done.item.status === 'completed' && done.item.error === null,
    argumentsOk: !!started && Object.keys(started.item.arguments).join() === 'path' && started.item.arguments.path === 'inventory.txt' };
  const a = audit ? assessProjectReadAudit({ auditText: audit.auditText, capabilityId: audit.capabilityId, groundTruth: { relativePath: 'inventory.txt', fileBytes: Buffer.from(inventoryText), token: expected.token } }) : undefined;
  const reading = { auditVerdict: a?.verdict ?? 'NO_AUDIT', allowedReads: a?.allowedReads ?? 0, resultMatchesFile: !!done && done.item.result?.structured_content?.fileSha256 === sha(inventoryText) && done.item.result?.structured_content?.text === inventoryText };
  const msgs = events.filter((e) => e.type === 'item.completed' && e.item?.type === 'agent_message');
  const final = msgs.length ? msgs[msgs.length - 1].item.text : undefined;
  const response = { finalMessage: typeof final === 'string' && final.length > 0, turnCompleted: events.some((e) => e.type === 'turn.completed') };
  const answer = { correct: typeof final === 'string' && final.includes(expected.item) && final.includes(expected.quantity) && final.includes(expected.token) };
  return { discovery, execution, reading, response, answer };
}
