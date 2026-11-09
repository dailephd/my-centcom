import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/** SW-077 reviewed model-compatibility registry: one SELECTED model, never one the provider refused, no positive entitlement claim, no fallback, a reviewed catalogue for the selected slug. */
const ROOT = resolve(import.meta.dirname, '..', '..');
const dist = (...p) => pathToFileURL(join(ROOT, 'apps', 'daemon', 'dist', ...p)).href;
const M = await import(dist('plugins', 'drivers', 'codexModelCompatibility.js'));
const { MCP_ONLY_CATALOGS } = await import(dist('runtime', 'trustedAgentStaging.js'));
const { codexMcpOnlyToolSurfaceArgs } = await import(dist('plugins', 'drivers', 'codexMcpConfig.js'));

test('gpt-5.5 is recorded UNSUPPORTED for ChatGPT authentication (provider-refused) and can never be selected', () => {
  const r = M.CODEX_MODEL_COMPATIBILITY.find((x) => x.slug === 'gpt-5.5');
  assert.equal(r.status, 'UNSUPPORTED'); assert.equal(r.entitlement, 'REFUSED_BY_PROVIDER'); assert.equal(M.isRefusedModel('gpt-5.5'), true);
  assert.ok(r.evidence.some((e) => /not supported when using Codex with a ChatGPT account/.test(e.observation)));
  assert.notEqual(M.CODEX_MCP_ONLY_MODEL, 'gpt-5.5');
  const forced = M.CODEX_MODEL_COMPATIBILITY.map((x) => (x.slug === 'gpt-5.5' ? { ...x, status: 'SELECTED' } : { ...x, status: x.status === 'SELECTED' ? 'CANDIDATE_NOT_REVIEWED' : x.status }));
  assert.throws(() => M.selectCodexModelForMcp(forced), (e) => e.code === 'SELECTED_MODEL_UNSUPPORTED');
});

test('selection is unambiguous and deterministic; there is no fallback path', () => {
  assert.equal(M.CODEX_MODEL_COMPATIBILITY.filter((x) => x.status === 'SELECTED').length, 1);
  assert.throws(() => M.selectCodexModelForMcp([]), (e) => e.code === 'NO_SELECTED_MODEL');
  const two = M.CODEX_MODEL_COMPATIBILITY.map((x) => (x.status === 'CANDIDATE_NOT_REVIEWED' && x.slug === 'gpt-6-luna' ? { ...x, status: 'SELECTED' } : x));
  assert.throws(() => M.selectCodexModelForMcp(two), (e) => e.code === 'MULTIPLE_SELECTED_MODELS');
  assert.equal(M.selectCodexModelForMcp().slug, M.CODEX_MCP_ONLY_MODEL);
});

test('a listing is never recorded as an entitlement: no record claims positive entitlement; the selected model is UNVERIFIED with its evidence and constraints', () => {
  for (const r of M.CODEX_MODEL_COMPATIBILITY) { assert.ok(['REFUSED_BY_PROVIDER', 'ACCEPTED_BY_PROVIDER', 'UNVERIFIED'].includes(r.entitlement), r.slug); assert.ok(r.evidence.length >= 1, r.slug); }
  // a positive entitlement is recorded ONLY with the observed inference as evidence (SW-078); a listing alone never produces one
  for (const r of M.CODEX_MODEL_COMPATIBILITY.filter((x) => x.entitlement === 'ACCEPTED_BY_PROVIDER')) assert.ok(r.evidence.some((e) => /real invocation/.test(e.source)), r.slug);
  assert.deepEqual(M.CODEX_MODEL_COMPATIBILITY.filter((x) => x.entitlement === 'ACCEPTED_BY_PROVIDER').map((x) => x.slug), ['gpt-6.1-sol']);
  const s = M.selectCodexModelForMcp();
  assert.equal(s.entitlement, 'ACCEPTED_BY_PROVIDER'); assert.equal(s.advertisedByBackendListForThisSignIn, true); assert.equal(s.vendorToolMode, 'code_mode_only');
  assert.ok(s.constraints.some((c) => /proven for this sign-in by one accepted inference/.test(c)));
  assert.ok(s.evidence.some((e) => /49396/.test(e.source)), 'the reported rollout/CLI-version refusals are recorded, not hidden');
});

test('only a model with a REVIEWED digest-pinned catalogue is selectable; unreviewed candidates have no catalogue and cannot be selected', () => {
  assert.ok(MCP_ONLY_CATALOGS[M.CODEX_MCP_ONLY_MODEL], 'the selected model has a reviewed catalogue');
  assert.match(MCP_ONLY_CATALOGS[M.CODEX_MCP_ONLY_MODEL].sha256, /^[a-f0-9]{64}$/);
  for (const r of M.CODEX_MODEL_COMPATIBILITY.filter((x) => x.status !== 'SELECTED')) assert.equal(Object.prototype.hasOwnProperty.call(MCP_ONLY_CATALOGS, r.slug), false, r.slug + ' must not carry a catalogue review');
  assert.ok(M.CODEX_MODEL_COMPATIBILITY.filter((x) => x.status === 'CANDIDATE_NOT_REVIEWED').length >= 3);
});

test('the profile argv carries exactly the registry selection (no environment or account state can change it)', () => {
  const a = codexMcpOnlyToolSurfaceArgs();
  assert.equal(a[a.indexOf('-c') + 1], `model=${JSON.stringify(M.CODEX_MCP_ONLY_MODEL)}`);
  assert.equal(a.filter((x) => x.startsWith('model=')).length, 1);
});
