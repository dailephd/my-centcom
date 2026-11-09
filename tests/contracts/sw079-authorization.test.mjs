import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { resolve } from 'node:path';
import * as A from '../fixtures/sw078Authorization.mjs';

/** SW-079: a new immutable single-use identity coexists with the consumed SW-078 record and the legacy counters; exercised WITHOUT any model request in an isolated temporary root. */
const ROOT = resolve(import.meta.dirname, '..', '..');
const mk = () => { const r = path.join(ROOT, '.switchyard-dev', 'cache', 'sw079', 't', 'auth-' + crypto.randomBytes(4).toString('hex')); fs.mkdirSync(r, { recursive: true }); return r; };
const STATEMENT = 'User directive SW-079 authorizes exactly one additional model-backed Codex invocation of gpt-6.1-sol, no retry, no fallback, 120 s.';
const EXPECT = { model: 'gpt-6.1-sol', codexVersion: '0.167.0', timeoutSeconds: 120 };
const rec = (root) => A.recordAuthorization({ root, directive: 'SW-079', model: 'gpt-6.1-sol', codexVersion: '0.167.0', statement: STATEMENT });

test('SW-079 has its own identity; a consumed SW-078 record does not block it and is never modified by it', () => {
  const root = mk();
  const old = A.recordAuthorization({ root, directive: 'SW-078', model: 'gpt-6.1-sol', codexVersion: '0.167.0', statement: STATEMENT.replace('SW-079', 'SW-078') });
  assert.equal(A.consumeAuthorization({ root, id: old.id, expected: EXPECT }).ok, true);
  const oldConsumed = path.join(A.authDirOf(root), `${old.id}.consumed`); const before = fs.readFileSync(oldConsumed, 'utf8');
  const a = rec(root); assert.equal(a.ok, true); assert.match(a.id, /^SW-079-[a-f0-9]{8}$/);
  assert.deepEqual(A.authorizationState(root, a.id), { consumed: false, finished: false });
  assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).ok, true);
  assert.equal(A.consumeAuthorization({ root, id: a.id, expected: EXPECT }).code, 'ALREADY_CONSUMED');
  assert.equal(A.consumeAuthorization({ root, id: old.id, expected: EXPECT }).code, 'ALREADY_CONSUMED', 'the SW-078 authorization stays consumed');
  assert.equal(fs.readFileSync(oldConsumed, 'utf8'), before);
});

test('the real SW-078 and legacy SW-076 history (if present) is intact and cannot be re-opened', () => {
  const real = A.authDirOf(ROOT);
  const consumed = fs.existsSync(real) ? fs.readdirSync(real).filter((n) => /^SW-078-[a-f0-9]{8}\.consumed$/.test(n)) : [];
  for (const n of consumed) { const id = n.replace('.consumed', ''); assert.equal(A.authorizationState(ROOT, id).consumed, true); assert.equal(A.consumeAuthorization({ root: ROOT, id, expected: EXPECT }).code, 'ALREADY_CONSUMED'); }
  assert.equal(A.recordAuthorization({ root: mk(), directive: 'SW-076', model: 'm', codexVersion: '1', statement: STATEMENT }).code, 'DIRECTIVE_NOT_AUTHORIZABLE');
});

test('SW-079 scope is exactly one invocation of the authorized model and version: any other model, version or longer timeout is refused without consuming', () => {
  const root = mk(); const a = rec(root);
  for (const bad of [{ ...EXPECT, model: 'gpt-5.5' }, { ...EXPECT, codexVersion: '0.168.0' }, { ...EXPECT, timeoutSeconds: 121 }]) assert.equal(A.consumeAuthorization({ root, id: a.id, expected: bad }).code, 'SCOPE_MISMATCH');
  assert.deepEqual(A.authorizationState(root, a.id), { consumed: false, finished: false });
});
