import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { resolve } from 'node:path';
import * as A from '../fixtures/sw078Authorization.mjs';

/** SW-078 per-authorization single-use accounting, exercised WITHOUT any model request in an isolated temporary root. */
const ROOT = resolve(import.meta.dirname, '..', '..');
const mk = () => { const r = path.join(ROOT, '.switchyard-dev', 'cache', 'sw078', 't', 'auth-' + crypto.randomBytes(4).toString('hex')); fs.mkdirSync(r, { recursive: true }); return r; };
const STATEMENT = 'User directive SW-078 authorizes exactly one model-backed Codex invocation of gpt-6.1-sol, no retry, no fallback, 120 s.';
const rec = (root, over = {}) => A.recordAuthorization({ root, directive: 'SW-078', model: 'gpt-6.1-sol', codexVersion: '0.167.0', statement: STATEMENT, ...over });
const EXPECT = { model: 'gpt-6.1-sol', codexVersion: '0.167.0', timeoutSeconds: 120 };

test('each authorization has its own immutable identity and is consumable exactly once; a second consumption is refused', () => {
  const root = mk(); const a = rec(root); assert.equal(a.ok, true); assert.match(a.id, /^SW-078-[a-f0-9]{8}$/);
  assert.deepEqual(A.authorizationState(root, a.id), { consumed: false, finished: false });
  const c1 = A.consumeAuthorization({ root, id: a.id, expected: EXPECT }); assert.equal(c1.ok, true); assert.equal(c1.statement, STATEMENT);
  assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).code, 'ALREADY_CONSUMED');
  assert.equal(A.finishAuthorization({ root, id: a.id, outcome: { phase: 'X' } }), true); assert.equal(A.finishAuthorization({ root, id: a.id, outcome: { phase: 'Y' } }), false, 'finished once');
  assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).code, 'ALREADY_CONSUMED', 'a finished run does not re-open the authorization');
  assert.deepEqual(A.authorizationState(root, a.id), { consumed: true, finished: true });
});

test('authorizations are independent: consuming one never affects another, and a legitimate new authorization works without any reset', () => {
  const root = mk(); const a = rec(root); const b = rec(root);
  assert.notEqual(a.id, b.id);
  assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).ok, true);
  assert.deepEqual(A.authorizationState(root, b.id), { consumed: false, finished: false });
  assert.equal(A.consumeAuthorization({ root, id: b.id, expected: EXPECT }).ok, true);
});

test('legacy authorizations (SW-070, SW-076) can never be re-authorized, and the legacy counter files are neither read nor written', () => {
  const root = mk();
  for (const d of A.LEGACY_CONSUMED_IDS) assert.equal(A.recordAuthorization({ root, directive: d, model: 'm', codexVersion: '1', statement: STATEMENT }).code, 'DIRECTIVE_NOT_AUTHORIZABLE');
  const legacy = path.join(root, '.switchyard-data', 'sw067'); fs.mkdirSync(legacy, { recursive: true });
  const f = path.join(legacy, 'sw076-model-run-count.txt'); fs.writeFileSync(f, '1 2026-11-09T10:55:49.100Z finished phase=FAILED\n');
  const before = fs.readFileSync(f, 'utf8'); const mtime = fs.statSync(f).mtimeMs;
  const a = rec(root); A.consumeAuthorization({ root, id: a.id, expected: EXPECT }); A.finishAuthorization({ root, id: a.id, outcome: {} });
  assert.equal(fs.readFileSync(f, 'utf8'), before); assert.equal(fs.statSync(f).mtimeMs, mtime);
  const forged = A.loadAuthorization(root, 'SW-076-0000abcd'); assert.equal(forged.ok, false);
});

test('scope is enforced at consumption: a different model, Codex version or a longer timeout than authorized is refused WITHOUT consuming', () => {
  const root = mk(); const a = rec(root);
  for (const bad of [{ ...EXPECT, model: 'gpt-5.5' }, { ...EXPECT, model: 'gpt-6-sol' }, { ...EXPECT, codexVersion: '0.168.0' }, { ...EXPECT, timeoutSeconds: 300 }]) assert.equal(A.consumeAuthorization({ root, id: a.id, expected: bad }).code, 'SCOPE_MISMATCH');
  assert.deepEqual(A.authorizationState(root, a.id), { consumed: false, finished: false }, 'a refused scope consumes nothing');
  assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).ok, true);
});

test('records cannot grant more than one invocation, a retry or a fallback, and cannot be tampered with', () => {
  const root = mk();
  for (const over of [{ maxInvocations: 2 }, { retries: 1 }, { fallbackAllowed: true }, { timeoutSeconds: 600 }, { statement: 'short' }]) assert.equal(rec(root, over).ok, false, JSON.stringify(over));
  const a = rec(root); const f = path.join(A.authDirOf(root), `${a.id}.authorization.json`);
  fs.chmodSync(f, 0o666); const t = JSON.parse(fs.readFileSync(f, 'utf8')); t.maxInvocations = 5; fs.writeFileSync(f, JSON.stringify(t));
  assert.equal(A.loadAuthorization(root, a.id).code, 'TAMPERED'); assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).code, 'TAMPERED');
  const c = rec(root); const g = path.join(A.authDirOf(root), `${c.id}.authorization.json`); fs.chmodSync(g, 0o666); const u = JSON.parse(fs.readFileSync(g, 'utf8')); u.statement = 'a different statement that was never given by the user'; fs.writeFileSync(g, JSON.stringify(u));
  assert.equal(A.loadAuthorization(root, c.id).code, 'TAMPERED', 'the statement digest binds the authorization to what the user said');
  assert.equal(A.consumeAuthorization({ root, id: 'SW-078-nonexistent', expected: EXPECT }).code, 'ID_INVALID');
  assert.equal(A.consumeAuthorization({ root, id: 'SW-078-deadbeef', expected: EXPECT }).code, 'NOT_FOUND');
});

test('concurrent consumption attempts of one authorization yield exactly one winner (exclusive create)', async () => {
  const root = mk(); const a = rec(root);
  const out = await Promise.all(Array.from({ length: 12 }, () => new Promise((r) => setImmediate(() => r(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }))))));
  assert.equal(out.filter((x) => x.ok).length, 1); assert.equal(out.filter((x) => x.code === 'ALREADY_CONSUMED').length, 11);
});
