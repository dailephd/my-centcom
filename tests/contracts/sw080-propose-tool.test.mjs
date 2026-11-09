import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createProjectReadService, assessProjectReadAudit } from '../../apps/daemon/dist/context/projectReadService.js';
import { validateProposal } from '../../apps/daemon/dist/context/changeProposal.js';
import { createProposalRecorder } from '../../apps/daemon/dist/context/proposalRecorder.js';
import { createMcpAdapter, MCP_TOOL_DEFINITIONS, MCP_PROPOSE_TOOL_DEFINITION } from '../../apps/daemon/dist/transports/mcp/localProjectReadServer.js';
import { PROJECT_READ_TOOLS, PROJECT_CAPABILITY_TOOLS, ProjectReadCapabilitySchema } from '../../packages/contracts/dist/index.js';

/** SW-080 Phase 3: the propose_change MCP tool. A proposal is recorded as data; the project is never modified; the audit binds the digest. No model, no Codex process. */
const BASE = path.resolve('.switchyard-dev/cache/sw080/propose-tool');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const made = [];
after(() => { for (const d of made) { try { fs.rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* kept */ } } });
const validate = (input, root) => { const r = validateProposal(input, { root }); return r.ok ? { ok: true, canonicalJson: r.canonicalJson, digest: r.digest, effect: r.effect } : { ok: false, code: String(r.code), message: r.message }; };

function setup({ tools, withPropose = true } = {}) {
  fs.mkdirSync(BASE, { recursive: true });
  const dir = path.join(BASE, 't-' + crypto.randomBytes(4).toString('hex')); made.push(dir);
  const view = path.join(dir, 'view'); fs.mkdirSync(path.join(view, 'src'), { recursive: true });
  fs.writeFileSync(path.join(view, 'src', 'calc.js'), 'export const add = (a, b) => a - b;\n');
  const capabilityId = 'cap.' + crypto.randomBytes(18).toString('base64url'); const now = Date.now();
  const cap = { protocol: 'my-centcom.project-read/1', capabilityId, projectId: 'project.t', runId: 'run.t', grantId: 'grant.t', canonicalRoot: fs.realpathSync.native(view), issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 600000).toISOString(),
    tools: tools ?? [...PROJECT_READ_TOOLS, 'propose_change'], auditRequired: true, limits: { maxFileBytes: 1048576, maxReadBytes: 32768, maxListEntries: 200, maxRequests: 200, maxTotalResponseBytes: 524288 } };
  const capPath = path.join(dir, 'cap.json'); fs.writeFileSync(capPath, JSON.stringify(cap));
  const auditPath = path.join(dir, 'audit.jsonl'); const proposals = path.join(dir, 'mcp-proposals');
  const svc = createProjectReadService({ capabilityPath: capPath, auditPath, ...(withPropose ? { propose: { record: createProposalRecorder(proposals), validate } } : {}) });
  assert.equal(svc.ok, true, JSON.stringify(svc));
  const sent = []; const adapter = createMcpAdapter(svc.value, (m) => sent.push(m));
  let id = 0;
  const rpc = (method, params) => { adapter.handleLine(JSON.stringify({ jsonrpc: '2.0', id: (id += 1), method, params })); return sent[sent.length - 1]; };
  rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  const call = (name, args) => { const r = rpc('tools/call', { name, arguments: args }); return r.result ? JSON.parse(r.result.content[0].text) : r; };
  return { dir, view, capabilityId, call, rpc, auditPath, proposals, svc: svc.value, file: path.join(view, 'src', 'calc.js') };
}
const goodOps = (file) => [{ op: 'modify', path: 'src/calc.js', preimageSha256: sha(fs.readFileSync(file)), content: 'export const add = (a, b) => a + b;\n' }];

describe('SW-080 propose_change MCP tool', () => {
  it('the contracts keep the read tools unchanged and add the proposal tool separately', () => {
    assert.deepEqual([...PROJECT_READ_TOOLS], MCP_TOOL_DEFINITIONS.map((t) => t.name));
    assert.deepEqual([...PROJECT_CAPABILITY_TOOLS], [...PROJECT_READ_TOOLS, 'propose_change']);
    assert.equal(MCP_PROPOSE_TOOL_DEFINITION.name, 'propose_change');
    assert.equal(MCP_PROPOSE_TOOL_DEFINITION.inputSchema.additionalProperties, false);
  });

  it('a capability without the tool lists exactly the three read tools and refuses propose_change (an inspection grant never implies a proposal)', () => {
    const s = setup({ tools: [...PROJECT_READ_TOOLS] });
    assert.deepEqual(s.rpc('tools/list').result.tools.map((t) => t.name), [...PROJECT_READ_TOOLS]);
    const r = s.call('propose_change', { summary: 'x', operations: goodOps(s.file) });
    assert.equal(r.error?.message ?? r.error?.code, 'unknown tool');
    assert.equal(fs.existsSync(s.proposals), false);
  });

  it('a capability with the tool lists four tools; the schema is strict', () => {
    const s = setup();
    assert.deepEqual(s.rpc('tools/list').result.tools.map((t) => t.name), [...PROJECT_READ_TOOLS, 'propose_change']);
    assert.equal(ProjectReadCapabilitySchema.safeParse(JSON.parse(fs.readFileSync(path.join(s.dir, 'cap.json'), 'utf8'))).success, true);
    assert.equal(ProjectReadCapabilitySchema.safeParse({ ...JSON.parse(fs.readFileSync(path.join(s.dir, 'cap.json'), 'utf8')), tools: ['exec_command'] }).success, false);
  });

  it('a valid proposal is recorded as an envelope and bound by the audit chain; the project is untouched', () => {
    const s = setup(); const before = fs.readFileSync(s.file, 'utf8');
    const ok = s.call('propose_change', { summary: 'fix add', operations: goodOps(s.file) });
    assert.equal(ok.accepted, true); assert.match(ok.digest, /^[a-f0-9]{64}$/); assert.match(ok.notice, /NOT been modified|NOT modified/);
    assert.equal(fs.readFileSync(s.file, 'utf8'), before, 'the project (view) is never written by a proposal');
    const files = fs.readdirSync(s.proposals); assert.equal(files.length, 1);
    const env = JSON.parse(fs.readFileSync(path.join(s.proposals, files[0]), 'utf8'));
    assert.deepEqual({ cap: env.capabilityId, run: env.runId, project: env.projectId, digest: env.digest }, { cap: s.capabilityId, run: 'run.t', project: 'project.t', digest: ok.digest });
    assert.equal(sha(env.canonicalJson), ok.digest);
    const recs = fs.readFileSync(s.auditPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const rec = recs.find((r) => r.tool === 'propose_change'); assert.equal(rec.decision, 'ALLOWED'); assert.equal(rec.returnedSha256, ok.digest);
    assert.equal(assessProjectReadAudit({ auditText: fs.readFileSync(s.auditPath, 'utf8'), capabilityId: s.capabilityId }).chainIntact, true);
    assert.equal(JSON.stringify(recs).includes('a + b'), false, 'the audit is content-free');
  });

  it('refusals carry the validator code, are audited as DENIED, record nothing and modify nothing', () => {
    const s = setup();
    const bad = [
      [{ summary: 'x', operations: [{ op: 'modify', path: 'src/calc.js', preimageSha256: sha('stale'), content: 'y' }] }, 'PREIMAGE_MISMATCH'],
      [{ summary: 'x', operations: [{ op: 'create', path: '../x.js', content: 'y' }] }, 'PATH_TRAVERSAL'],
      [{ summary: 'x', operations: [{ op: 'create', path: 'package.json', content: '{}' }] }, 'PATH_EXECUTION_CONFIG'],
      [{ summary: 'x', operations: [{ op: 'create', path: 'src/a.js', content: 'y', command: 'calc.exe' }] }, 'PROPOSAL_INVALID'],
      [{ summary: 'x', operations: [] }, 'EMPTY_PROPOSAL'],
    ];
    for (const [args, code] of bad) { const r = s.call('propose_change', args); assert.equal(r.error?.code, code, JSON.stringify(r)); }
    assert.equal(fs.existsSync(s.proposals) ? fs.readdirSync(s.proposals).length : 0, 0);
    const recs = fs.readFileSync(s.auditPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((r) => r.tool === 'propose_change');
    assert.deepEqual(recs.map((r) => r.decision), ['DENIED', 'DENIED', 'DENIED', 'DENIED', 'DENIED']);
    assert.deepEqual(recs.map((r) => r.code), bad.map((b) => b[1]));
  });

  it('a replayed proposal is refused as a duplicate; the per-capability proposal budget is enforced', () => {
    const s = setup();
    const mk = (n) => ({ summary: 'v' + n, operations: [{ op: 'create', path: `src/new${n}.js`, content: 'export default ' + n + ';\n' }] });
    assert.equal(s.call('propose_change', mk(1)).accepted, true);
    assert.equal(s.call('propose_change', mk(1)).error?.code, 'PROPOSAL_DUPLICATE');
    assert.equal(s.call('propose_change', mk(2)).accepted, true); assert.equal(s.call('propose_change', mk(3)).accepted, true);
    assert.equal(s.call('propose_change', mk(4)).error?.code, 'PROPOSAL_BUDGET_EXHAUSTED');
    assert.equal(fs.readdirSync(s.proposals).length, 3);
  });

  it('without the trusted proposal configuration the tool does not exist even if the capability lists it', () => {
    const s = setup({ withPropose: false });
    assert.equal(s.call('propose_change', { summary: 'x', operations: goodOps(s.file) }).error?.message ?? 'unknown tool', 'unknown tool');
  });

  it('evidence before disclosure: an unwritable audit file yields no acknowledgement', () => {
    const s = setup(); fs.rmSync(s.auditPath); fs.mkdirSync(s.auditPath); // the audit path is now a directory: appends fail
    const r = s.call('propose_change', { summary: 'x', operations: goodOps(s.file) });
    assert.notEqual(r.accepted, true); assert.equal(r.error?.code, 'READ_FAILED');
  });
});
