import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/**
 * SW-078 per-authorization, single-use MODEL INVOCATION ACCOUNTING (test-tree helper; owns no product behaviour).
 *
 * The SW-076 harness used ONE global counter file, so a legitimately new authorization could never be honoured without erasing history. Each approved invocation now has its OWN immutable identity:
 *   <root>/.switchyard-data/model-authorizations/<id>.authorization.json   created once (exclusive), read-only, never rewritten: scope = directive, model, Codex version, ceiling, retries, fallback
 *   <root>/.switchyard-data/model-authorizations/<id>.consumed             created once with an EXCLUSIVE create BEFORE the launch (a crash can never grant a second run); holds the authorization digest
 *   <root>/.switchyard-data/model-authorizations/<id>.finished.json        created once after the run (outcome only)
 * Consumption state is therefore enforced per id by the filesystem itself (O_EXCL), independent of every other id and of the legacy counters (.switchyard-data/sw067/*.txt), which are NEVER read, reset or
 * modified here and whose ids can never be re-authorized.
 */
export const LEGACY_CONSUMED_IDS = Object.freeze(['SW-070', 'SW-076']);
const ID = /^SW-[0-9]{3}-[a-f0-9]{8}$/;
export const authDirOf = (root) => path.join(root, '.switchyard-data', 'model-authorizations');
const sha = (t) => crypto.createHash('sha256').update(t, 'utf8').digest('hex');
const file = (root, id, ext) => path.join(authDirOf(root), `${id}.${ext}`);

export function recordAuthorization({ root, directive, model, codexVersion, timeoutSeconds = 120, maxInvocations = 1, retries = 0, fallbackAllowed = false, statement, now = () => new Date() }) {
  if (!/^SW-[0-9]{3}$/.test(directive) || LEGACY_CONSUMED_IDS.includes(directive)) return { ok: false, code: 'DIRECTIVE_NOT_AUTHORIZABLE' };
  if (typeof model !== 'string' || !model || typeof codexVersion !== 'string' || typeof statement !== 'string' || statement.trim().length < 20) return { ok: false, code: 'SCOPE_INVALID' };
  if (maxInvocations !== 1 || retries !== 0 || fallbackAllowed !== false || !(timeoutSeconds > 0 && timeoutSeconds <= 120)) return { ok: false, code: 'SCOPE_INVALID' };
  const id = `${directive}-${crypto.randomBytes(4).toString('hex')}`;
  const body = { schema: 'my-centcom.model-authorization/1', id, directive, model, codexVersion, timeoutSeconds, maxInvocations, retries, fallbackAllowed, statement, statementSha256: sha(statement), issuedAt: now().toISOString() };
  const text = JSON.stringify(body, null, 2);
  fs.mkdirSync(authDirOf(root), { recursive: true });
  try { fs.writeFileSync(file(root, id, 'authorization.json'), text, { flag: 'wx' }); } catch { return { ok: false, code: 'ALREADY_EXISTS' }; }
  try { fs.chmodSync(file(root, id, 'authorization.json'), 0o444); } catch { /* best effort */ }
  return { ok: true, id, digest: sha(text), body };
}

export function loadAuthorization(root, id) {
  if (!ID.test(String(id))) return { ok: false, code: 'ID_INVALID' };
  const f = file(root, id, 'authorization.json');
  let text; try { text = fs.readFileSync(f, 'utf8'); } catch { return { ok: false, code: 'NOT_FOUND' }; }
  let b; try { b = JSON.parse(text); } catch { return { ok: false, code: 'TAMPERED' }; }
  if (b.schema !== 'my-centcom.model-authorization/1' || b.id !== id || b.statementSha256 !== sha(String(b.statement)) || b.maxInvocations !== 1 || b.retries !== 0 || b.fallbackAllowed !== false || LEGACY_CONSUMED_IDS.includes(b.directive)) return { ok: false, code: 'TAMPERED' };
  return { ok: true, body: b, digest: sha(text) };
}

export function authorizationState(root, id) {
  return { consumed: fs.existsSync(file(root, id, 'consumed')), finished: fs.existsSync(file(root, id, 'finished.json')) };
}

/** Verifies scope against what is about to run, then consumes the single use with an EXCLUSIVE create. Returns { ok:false, code } without side effects on any refusal. */
export function consumeAuthorization({ root, id, expected, now = () => new Date() }) {
  const a = loadAuthorization(root, id);
  if (!a.ok) return a;
  const b = a.body;
  if (b.model !== expected.model || b.codexVersion !== expected.codexVersion || b.timeoutSeconds < expected.timeoutSeconds) return { ok: false, code: 'SCOPE_MISMATCH' };
  try { fs.writeFileSync(file(root, id, 'consumed'), JSON.stringify({ id, authorizationSha256: a.digest, startedAt: now().toISOString(), pid: process.pid }), { flag: 'wx' }); } catch { return { ok: false, code: 'ALREADY_CONSUMED' }; }
  return { ok: true, id, authorizationSha256: a.digest, statement: b.statement };
}

export function finishAuthorization({ root, id, outcome, now = () => new Date() }) {
  try { fs.writeFileSync(file(root, id, 'finished.json'), JSON.stringify({ id, finishedAt: now().toISOString(), ...outcome }), { flag: 'wx' }); return true; } catch { return false; }
}
