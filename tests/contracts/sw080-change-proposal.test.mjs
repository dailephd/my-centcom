import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { validateProposal, revalidateStored, CP_LIMITS, CP_DEFAULT_PROTECTED_PREFIXES } from '../../apps/daemon/dist/context/changeProposal.js';

/** SW-080 Phase 3: proposal validation. Pure data in, canonical proposal or a named refusal out; nothing is ever written to the project. */
const BASE = path.resolve('.switchyard-dev/cache/sw080/proposal');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
let root; let outside;

before(() => { fs.mkdirSync(BASE, { recursive: true }); });
let seq = 0;
function project() {
  const d = path.join(BASE, 'proj-' + (seq += 1) + '-' + crypto.randomBytes(3).toString('hex')); fs.mkdirSync(path.join(d, 'src'), { recursive: true }); fs.mkdirSync(path.join(d, 'tests'), { recursive: true });
  fs.writeFileSync(path.join(d, 'src', 'calc.js'), 'export const add = (a, b) => a - b;\n'); fs.writeFileSync(path.join(d, 'src', 'other.js'), 'export const x = 1;\n');
  fs.writeFileSync(path.join(d, 'tests', 'calc.test.js'), 'test\n'); fs.writeFileSync(path.join(d, 'package.json'), '{"scripts":{"test":"node --test"}}\n');
  fs.writeFileSync(path.join(d, 'README.md'), '# demo\n');
  return fs.realpathSync.native(d);
}
after(() => { try { fs.rmSync(BASE, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* retained for inspection */ } void root; void outside; });

const V = (r, ops, summary = 'fix add') => validateProposal({ summary, operations: ops }, { root: r });
const mod = (r, p, content, pre) => ({ op: 'modify', path: p, preimageSha256: pre ?? sha(fs.readFileSync(path.join(r, p))), content });

describe('SW-080 change proposal: accepted shapes', () => {
  it('a valid modify yields a canonical proposal, a stable digest and an effect classification; the project is untouched', () => {
    const r = project(); const before = sha(fs.readFileSync(path.join(r, 'src/calc.js')));
    const a = V(r, [mod(r, 'src/calc.js', 'export const add = (a, b) => a + b;\n')]);
    assert.equal(a.ok, true, JSON.stringify(a));
    assert.deepEqual({ w: a.effect.classification, d: a.effect.destructive, n: a.effect.operations, m: a.effect.modifies, paths: a.effect.paths }, { w: 'write_project', d: false, n: 1, m: 1, paths: ['src/calc.js'] });
    assert.equal(a.digest, sha(a.canonicalJson));
    const again = V(r, [mod(r, 'src/calc.js', 'export const add = (a, b) => a + b;\n')]); assert.equal(again.digest, a.digest, 'deterministic');
    assert.equal(sha(fs.readFileSync(path.join(r, 'src/calc.js'))), before, 'validation never writes');
    assert.equal(revalidateStored(a.canonicalJson, { root: r }).digest, a.digest);
  });
  it('operation order does not change the digest; create, delete and rename classify correctly', () => {
    const r = project();
    const ops = [{ op: 'create', path: 'src/new.js', content: 'export default 1;\n' }, { op: 'delete', path: 'src/other.js', preimageSha256: sha(fs.readFileSync(path.join(r, 'src/other.js'))) },
      { op: 'rename', path: 'README.md', to: 'docs.md', preimageSha256: sha(fs.readFileSync(path.join(r, 'README.md'))) }];
    const a = V(r, ops), b = V(r, [...ops].reverse());
    assert.equal(a.ok, true, JSON.stringify(a)); assert.equal(a.digest, b.digest);
    assert.deepEqual({ c: a.effect.creates, d: a.effect.deletes, rn: a.effect.renames, destructive: a.effect.destructive }, { c: 1, d: 1, rn: 1, destructive: true });
  });
});

describe('SW-080 change proposal: refusals (each must name its reason and write nothing)', () => {
  const refuse = (ops, code, name = code) => it(name, () => { const r = project(); const f = typeof ops === 'function' ? ops(r) : ops; const x = V(r, f); assert.equal(x.ok, false, JSON.stringify(x)); assert.equal(x.code, code, JSON.stringify(x)); });

  refuse((r) => [mod(r, 'src/calc.js', 'x', sha('stale'))], 'PREIMAGE_MISMATCH', 'a wrong or stale preimage hash');
  refuse((r) => [{ op: 'modify', path: 'src/calc.js', content: 'x' }], 'PROPOSAL_INVALID', 'a modify without preimageSha256 is not even well-formed');
  refuse((r) => [{ op: 'modify', path: 'src/calc.js', preimageSha256: 'abc', content: 'x' }], 'PREIMAGE_REQUIRED', 'a malformed preimage hash');
  refuse([{ op: 'create', path: '../escape.js', content: 'x' }], 'PATH_TRAVERSAL', 'parent traversal');
  refuse([{ op: 'create', path: 'src/../../escape.js', content: 'x' }], 'PATH_TRAVERSAL', 'embedded traversal');
  refuse([{ op: 'create', path: 'C:/Windows/x.js', content: 'x' }], 'PATH_ABSOLUTE', 'an absolute drive path');
  refuse([{ op: 'create', path: '/etc/x.js', content: 'x' }], 'PATH_ABSOLUTE', 'a rooted path');
  refuse([{ op: 'create', path: 'src\\new.js', content: 'x' }], 'PATH_ALTERNATE_SYNTAX', 'backslash separators');
  refuse([{ op: 'create', path: 'src/new.js:stream', content: 'x' }], 'PATH_STREAM', 'an NTFS alternate data stream');
  refuse([{ op: 'create', path: 'src/new.js::$DATA', content: 'x' }], 'PATH_STREAM', 'the ::$DATA stream form');
  refuse([{ op: 'create', path: 'src/NUL.js', content: 'x' }], 'PATH_DEVICE', 'a Windows device name');
  refuse([{ op: 'create', path: 'src/new.js.', content: 'x' }], 'PATH_ALTERNATE_SYNTAX', 'a trailing dot');
  refuse([{ op: 'create', path: 'src/new.js ', content: 'x' }], 'PATH_INVALID', 'a trailing space');
  refuse([{ op: 'create', path: 'src/a*.js', content: 'x' }], 'PATH_ALTERNATE_SYNTAX', 'a wildcard');
  refuse([{ op: 'create', path: '.git/hooks/pre-commit.js', content: 'x' }], 'PATH_DENIED_POLICY', 'Git internals');
  refuse([{ op: 'create', path: '.GIT/config.json', content: 'x' }], 'PATH_DENIED_POLICY', 'Git internals in another case');
  refuse([{ op: 'create', path: 'GIT~1/x.js', content: 'x' }], 'PATH_DENIED_POLICY', 'a Git 8.3 short name');
  refuse([{ op: 'create', path: 'src/.env.js', content: 'x' }], 'PATH_DENIED_POLICY', 'a credential file name');
  refuse([{ op: 'create', path: 'src/key.pem', content: 'x' }], 'PATH_DENIED_POLICY', 'a private key');
  refuse([{ op: 'create', path: '.gitattributes', content: 'x' }], 'PATH_EXECUTION_CONFIG', 'Git filter configuration');
  refuse((r) => [mod(r, 'package.json', '{}')], 'PATH_EXECUTION_CONFIG', 'package.json (script runner authority)');
  refuse([{ op: 'create', path: 'node_modules/x/index.js', content: 'x' }], 'PATH_EXECUTION_CONFIG', 'node_modules');
  refuse([{ op: 'create', path: '.github/workflows/ci.json', content: 'x' }], 'PATH_EXECUTION_CONFIG', 'CI configuration');
  refuse([{ op: 'create', path: 'src/run.cmd', content: 'x' }], 'EXTENSION_NOT_ALLOWED', 'a script extension (.cmd)');
  refuse([{ op: 'create', path: 'src/run.ps1', content: 'x' }], 'EXTENSION_NOT_ALLOWED', 'a script extension (.ps1)');
  refuse([{ op: 'create', path: 'src/run.exe', content: 'x' }], 'EXTENSION_NOT_ALLOWED', 'an executable extension');
  refuse([{ op: 'create', path: 'src/noext', content: 'x' }], 'EXTENSION_NOT_ALLOWED', 'no extension');
  refuse((r) => [mod(r, 'tests/calc.test.js', 'x')], 'PATH_PROTECTED', 'editing the independent acceptance tests');
  refuse([{ op: 'create', path: 'Tests/new.test.js', content: 'x' }], 'PATH_PROTECTED', 'the protected prefix in another case');
  refuse([{ op: 'create', path: 'src/a.js', content: 'x' }, { op: 'create', path: 'SRC/A.js', content: 'y' }], 'DUPLICATE_PATH', 'two operations on one path (case-insensitive)');
  refuse((r) => [mod(r, 'src/calc.js', 'x'), { op: 'delete', path: 'src/calc.js', preimageSha256: sha(fs.readFileSync(path.join(r, 'src/calc.js'))) }], 'DUPLICATE_PATH', 'modify + delete of one file');
  refuse([{ op: 'create', path: 'src/calc.js', content: 'x' }], 'TARGET_EXISTS', 'creating over an existing file');
  refuse([{ op: 'create', path: 'missing/dir/new.js', content: 'x' }], 'PARENT_MISSING', 'a parent directory that does not exist');
  refuse([{ op: 'delete', path: 'src/ghost.js', preimageSha256: sha('x') }], 'TARGET_MISSING', 'deleting a file that is not there');
  refuse((r) => [{ op: 'rename', path: 'src/calc.js', to: 'src/other.js', preimageSha256: sha(fs.readFileSync(path.join(r, 'src/calc.js'))) }], 'TARGET_EXISTS', 'renaming onto an existing file');
  refuse((r) => [{ op: 'rename', path: 'src/calc.js', to: 'SRC/CALC.JS', preimageSha256: sha(fs.readFileSync(path.join(r, 'src/calc.js'))) }], 'RENAME_INVALID', 'a case-only rename');
  refuse((r) => [{ op: 'rename', path: 'src/calc.js', to: '../out.js', preimageSha256: sha(fs.readFileSync(path.join(r, 'src/calc.js'))) }], 'PATH_TRAVERSAL', 'renaming out of the project');
  refuse((r) => [mod(r, 'src/calc.js', fs.readFileSync(path.join(r, 'src/calc.js'), 'utf8'))], 'NO_CHANGE', 'a modify that changes nothing');
  refuse([{ op: 'create', path: 'src/n.js', content: 'a\u0000b' }], 'CONTENT_INVALID', 'a NUL byte in content');
  refuse([{ op: 'create', path: 'src/n.js', content: 'a\u001b[31mred' }], 'CONTENT_INVALID', 'a terminal escape in content');
  refuse([{ op: 'create', path: 'src/n.js', content: 'a' + String.fromCharCode(0xd800) + 'b' }], 'CONTENT_INVALID', 'a lone surrogate in content');
  refuse([{ op: 'create', path: 'src/n.js', content: 'x'.repeat(CP_LIMITS.maxFileContentBytes + 1) }], 'TOO_LARGE', 'one file over the size limit');
  refuse(Array.from({ length: 5 }, (_, i) => ({ op: 'create', path: `src/f${i}.js`, content: 'x'.repeat(60_000) })), 'TOO_LARGE', 'total content over the limit');
  refuse(Array.from({ length: CP_LIMITS.maxOperations + 1 }, (_, i) => ({ op: 'create', path: `src/g${i}.js`, content: 'x' })), 'TOO_MANY_OPERATIONS', 'too many operations');
  refuse([], 'EMPTY_PROPOSAL', 'an empty proposal');
  refuse([{ op: 'create', path: 'src/n.js', content: 'x', command: 'calc.exe' }], 'PROPOSAL_INVALID', 'an extra key such as a command is never ignored');
  refuse([{ op: 'exec', path: 'src/n.js' }], 'PROPOSAL_INVALID', 'an unknown operation kind');
  refuse([{ op: 'create', path: 'src/n.js', content: 5 }], 'CONTENT_INVALID', 'non-string content');
  refuse([{ op: 'create', path: 7, content: 'x' }], 'PATH_INVALID', 'a non-string path');

  it('malformed top-level values: arrays, extra keys, bad summary, prototype tricks', () => {
    const r = project();
    for (const bad of [null, [], 'x', 5, { summary: 's' }, { operations: [] }, { summary: 's', operations: [], extra: 1 }, { summary: '', operations: [{ op: 'create', path: 'src/a.js', content: 'x' }] },
      { summary: 'a\nb', operations: [{ op: 'create', path: 'src/a.js', content: 'x' }] }, { summary: 'x'.repeat(501), operations: [{ op: 'create', path: 'src/a.js', content: 'x' }] },
      JSON.parse('{"summary":"s","operations":[{"op":"create","path":"src/a.js","content":"x","__proto__":{"admin":true}}]}'), Object.create({ summary: 's', operations: [] })]) {
      assert.equal(validateProposal(bad, { root: r }).ok, false, JSON.stringify(bad)?.slice(0, 80));
    }
  });

  it('a stored proposal that is altered, reordered or reformatted is refused on revalidation', () => {
    const r = project(); const a = V(r, [mod(r, 'src/calc.js', 'export const add = (a, b) => a + b;\n')]);
    assert.equal(revalidateStored(a.canonicalJson.replace('a + b', 'a * b'), { root: r }).ok, true, 'a different but valid content is simply a different proposal (a different digest)');
    assert.notEqual(revalidateStored(a.canonicalJson.replace('a + b', 'a * b'), { root: r }).digest, a.digest);
    assert.equal(revalidateStored(JSON.stringify(JSON.parse(a.canonicalJson), null, 2), { root: r }).code, 'PROPOSAL_INVALID', 'non-canonical bytes');
    assert.equal(revalidateStored('{not json', { root: r }).ok, false);
    fs.writeFileSync(path.join(r, 'src/calc.js'), 'changed underneath\n');
    assert.equal(revalidateStored(a.canonicalJson, { root: r }).code, 'PREIMAGE_MISMATCH', 'a concurrent change makes the stored proposal stale');
  });
});

describe('SW-080 change proposal: links, junctions and hard links', () => {
  it('a junction inside the project, a path through it, a hard-linked file and a directory-as-file are refused', (t) => {
    const r = project(); const out = path.join(BASE, 'outside-' + crypto.randomBytes(3).toString('hex')); fs.mkdirSync(out); fs.writeFileSync(path.join(out, 'secret.js'), 'outside\n');
    try { execFileSync(path.join(process.env.SystemRoot, 'System32', 'cmd.exe'), ['/c', 'mklink', '/J', path.join(r, 'src', 'jct'), out], { windowsHide: true, stdio: 'ignore' }); } catch { return t.skip('junction creation unavailable'); }
    const viaJunction = V(r, [{ op: 'create', path: 'src/jct/new.js', content: 'x' }]); assert.equal(viaJunction.ok, false, JSON.stringify(viaJunction));
    const modViaJunction = V(r, [{ op: 'modify', path: 'src/jct/secret.js', preimageSha256: sha('outside\n'), content: 'y' }]); assert.equal(modViaJunction.ok, false, JSON.stringify(modViaJunction));
    fs.linkSync(path.join(r, 'src', 'other.js'), path.join(r, 'src', 'hard.js'));
    for (const p of ['src/hard.js', 'src/other.js']) { const h = V(r, [{ op: 'modify', path: p, preimageSha256: sha('x'), content: 'y' }]); assert.equal(h.ok, false); assert.notEqual(h.code, 'PREIMAGE_MISMATCH', 'hard links are refused before any hash is compared: ' + p); }
    assert.equal(V(r, [{ op: 'delete', path: 'src', preimageSha256: sha('x') }]).ok, false);
    fs.rmSync(path.join(r, 'src', 'jct'), { recursive: false, force: true }); // removes the junction itself, never its target
    assert.equal(fs.readFileSync(path.join(out, 'secret.js'), 'utf8'), 'outside\n', 'the junction target is untouched');
  });

  it('a symbolic link is refused when the platform lets this account create one', (t) => {
    const r = project();
    try { fs.symlinkSync(path.join(r, 'src', 'other.js'), path.join(r, 'src', 'sym.js'), 'file'); } catch { return t.skip('symbolic links need a privilege this account does not hold'); }
    assert.equal(V(r, [{ op: 'modify', path: 'src/sym.js', preimageSha256: sha('x'), content: 'y' }]).code, 'PATH_LINK');
  });

  it('the default protected prefixes are exactly the documented set', () => { assert.deepEqual([...CP_DEFAULT_PROTECTED_PREFIXES], ['test/', 'tests/', '__tests__/', 'spec/']); });
});
