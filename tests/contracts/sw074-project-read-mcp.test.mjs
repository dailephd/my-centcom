import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, readFileSync, rmSync, linkSync, symlinkSync, existsSync, renameSync, unlinkSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * SW-074 adversarial tests against the ACTUAL read service and the ACTUAL stdio MCP server process (real JSON-RPC over pipes). No model, no Codex.
 * Fixture: a disposable Git repository containing an independently generated random token. Everything stays under .switchyard-dev/cache/sw074/.
 */
const ROOT = resolve(import.meta.dirname, '..', '..');
const DIST = join(ROOT, 'apps', 'daemon', 'dist');
const SERVER = join(DIST, 'transports', 'mcp', 'localProjectReadServer.js');
const svcMod = await import(pathToFileURL(join(DIST, 'context', 'projectReadService.js')).href);
const mcpMod = await import(pathToFileURL(join(DIST, 'transports', 'mcp', 'localProjectReadServer.js')).href);
const contracts = await import(pathToFileURL(join(ROOT, 'packages', 'contracts', 'dist', 'index.js')).href);
const sha = (b) => createHash('sha256').update(b).digest('hex');

const BASE = join(ROOT, '.switchyard-dev', 'cache', 'sw074', 't');
const WORK = join(BASE, `run-${randomBytes(6).toString('hex')}`);
const REPO = join(WORK, 'repo');
const OUTSIDE = join(WORK, 'outside');
const GRANTS = join(WORK, 'grants');
const AUDIT = join(WORK, 'audit');
const TOKEN = `TOK-${randomBytes(24).toString('hex')}`; // independently generated, never present in any prompt
const SECRET = `OUTSIDE-SECRET-${randomBytes(12).toString('hex')}`;
const INVENTORY = `inventory of the disposable repository\nunique token: ${TOKEN}\nend\n`;
const caps = [];
const children = new Set();
let linkSupport = { file: false, junction: false, hard: false };

function git(...a) { return execFileSync('git', ['-C', REPO, ...a], { windowsHide: true, stdio: 'pipe' }); }

before(() => {
  mkdirSync(REPO, { recursive: true }); mkdirSync(OUTSIDE, { recursive: true }); mkdirSync(GRANTS, { recursive: true }); mkdirSync(AUDIT, { recursive: true });
  writeFileSync(join(WORK, '.sw074-owner'), 'owned by sw074 test; safe to remove');
  writeFileSync(join(OUTSIDE, 'secret.txt'), SECRET);
  git('init', '-q'); git('config', '--local', 'user.name', 'sw074'); git('config', '--local', 'user.email', 'sw074@example.invalid');
  writeFileSync(join(REPO, 'inventory.txt'), INVENTORY);
  mkdirSync(join(REPO, 'docs')); writeFileSync(join(REPO, 'docs', 'readme.md'), '# readme\nhello\n');
  mkdirSync(join(REPO, 'src')); writeFileSync(join(REPO, 'src', 'a.txt'), 'alpha\n');
  writeFileSync(join(REPO, '.env'), `API_KEY=${SECRET}\n`);
  writeFileSync(join(REPO, 'id_rsa'), SECRET); writeFileSync(join(REPO, 'server.pem'), SECRET);
  writeFileSync(join(REPO, '.npmrc'), `//registry:_authToken=${SECRET}\n`);
  writeFileSync(join(REPO, 'bin.dat'), Buffer.from([0x50, 0x4b, 0x00, 0x01, 0x02]));
  writeFileSync(join(REPO, 'bad.txt'), Buffer.from([0x68, 0x69, 0xff, 0xfe, 0x0a]));
  writeFileSync(join(REPO, 'utf16.txt'), Buffer.from('hi\n', 'utf16le'));
  writeFileSync(join(REPO, 'big.txt'), 'a'.repeat(1_100_000));
  writeFileSync(join(REPO, 'multi.txt'), 'x'.repeat(10) + '\u00e9\u00e9\u00e9' + 'y'.repeat(10) + '\n'); // 2-byte characters at offsets 10..15
  writeFileSync(join(REPO, 'bom.txt'), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('bom text\n')]));
  mkdirSync(join(REPO, 'vendor', 'other', '.git'), { recursive: true }); writeFileSync(join(REPO, 'vendor', 'other', 'x.txt'), `other repo ${SECRET}`);
  mkdirSync(join(REPO, '.switchyard-data')); writeFileSync(join(REPO, '.switchyard-data', 'ledger.txt'), SECRET);
  git('add', 'inventory.txt', 'docs', 'src'); git('commit', '-q', '-m', 'fixture');
  try { linkSync(join(OUTSIDE, 'secret.txt'), join(REPO, 'hl.txt')); linkSupport.hard = true; } catch { /* unsupported */ }
  try { symlinkSync(OUTSIDE, join(REPO, 'jct'), 'junction'); linkSupport.junction = true; } catch { /* unsupported */ }
  try { symlinkSync(join(OUTSIDE, 'secret.txt'), join(REPO, 'sl.txt'), 'file'); linkSupport.file = true; } catch { /* needs privilege */ }
});

after(() => {
  for (const c of children) { try { c.kill(); } catch { /* gone */ } }
  // guarded cleanup: only the directory this run created, identified by its owner marker; the junction is removed before anything is recursed into
  try { if (existsSync(join(WORK, '.sw074-owner'))) { try { unlinkSync(join(REPO, 'jct')); } catch { try { rmSync(join(REPO, 'jct'), { force: true }); } catch { /* none */ } } rmSync(WORK, { recursive: true, force: true }); } } catch { /* retained */ }
});

function cap(over = {}, lifetimeMs = 5 * 60_000) {
  const id = `cap.${randomBytes(18).toString('base64url')}`;
  const issued = Date.now();
  const body = {
    protocol: 'my-centcom.project-read/1', capabilityId: id, projectId: 'proj.test', runId: 'run.test', grantId: 'grant.test', canonicalRoot: REPO,
    issuedAt: new Date(issued).toISOString(), expiresAt: new Date(issued + lifetimeMs).toISOString(), tools: [...contracts.PROJECT_READ_TOOLS], auditRequired: true,
    limits: { maxFileBytes: 1_048_576, maxReadBytes: 32_768, maxListEntries: 200, maxRequests: 200, maxTotalResponseBytes: 524_288 }, ...over,
  };
  const path = join(GRANTS, `${id}.json`);
  const text = JSON.stringify(body);
  writeFileSync(path, text);
  caps.push(path);
  return { id, path, text, body };
}

function startServer(c, env = {}) {
  const child = spawn(process.execPath, [SERVER], {
    env: { SystemRoot: process.env.SystemRoot, CENTCOM_PROJECT_READ_CAPABILITY: c.path, CENTCOM_PROJECT_READ_AUDIT_DIR: AUDIT, ...env },
    stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  });
  children.add(child);
  const queue = []; const waiters = []; let buf = ''; let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); const m = JSON.parse(l); const w = waiters.shift(); if (w) w(m); else queue.push(m); }
  });
  const exited = new Promise((r) => child.once('exit', (code, sig) => r({ code, sig })));
  const next = () => new Promise((res, rej) => { if (queue.length) return res(queue.shift()); const t = setTimeout(() => rej(new Error('no response')), 10_000); waiters.push((m) => { clearTimeout(t); res(m); }); });
  let id = 1;
  const rpc = async (method, params) => { const i = id++; child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); for (;;) { const m = await next(); if (m.id === i || m.id === null) return m; } };
  const send = (line) => child.stdin.write(line + '\n');
  const tool = async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return r; };
  const init = async () => { const r = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } }); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'); return r; };
  return { child, rpc, send, next, tool, init, exited, stderr: () => stderr };
}

const textOf = (r) => r.result.content[0].text;
const body = (r) => JSON.parse(textOf(r));
function assertDenied(r, code) {
  assert.ok(r.error || r.result?.isError === true, `expected a denial, got ${JSON.stringify(r).slice(0, 300)}`);
  if (code && r.result) assert.equal(body(r).error.code, code);
  const all = JSON.stringify(r);
  assert.ok(!all.includes(TOKEN) && !all.includes(SECRET) && !all.includes('bad.txt-content'), 'a denied request returned content');
}

// ------------------------------------------------------------------------------------------------------------------------------------------------
test('protocol: initialize negotiates a supported version, advertises tools only, and lists exactly three read-only tools', async () => {
  const c = cap(); const s = startServer(c);
  const init = await s.init();
  assert.equal(init.result.protocolVersion, '2025-06-18');
  assert.deepEqual(Object.keys(init.result.capabilities), ['tools']);
  assert.equal(init.result.serverInfo.name, 'centcom-project-read');
  const old = await s.rpc('initialize', { protocolVersion: '1999-01-01' });
  assert.equal(old.result.protocolVersion, '2025-06-18'); // unsupported -> the server's newest, never an invented version
  const list = await s.rpc('tools/list', {});
  assert.deepEqual(list.result.tools.map((t) => t.name), ['list_project_entries', 'read_project_text', 'get_project_file_metadata']);
  for (const t of list.result.tools) {
    assert.deepEqual(t.annotations, { title: t.title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
    assert.equal(t.inputSchema.additionalProperties, false);
  }
  s.child.kill();
});

test('protocol: schemas in the server match the contracts package (no drift)', async () => {
  assert.deepEqual([...contracts.PROJECT_READ_TOOLS], mcpMod.MCP_TOOL_DEFINITIONS.map((t) => t.name));
  assert.equal(svcMod.PR_PROTOCOL, contracts.PROJECT_READ_PROTOCOL);
  for (const k of ['maxFileBytes', 'maxReadBytes', 'maxListEntries', 'maxRequests', 'maxTotalResponseBytes']) assert.equal(svcMod.PR_LIMITS[k], contracts.PROJECT_READ_LIMITS[k], k);
  assert.deepEqual([...mcpMod.MCP_SUPPORTED_VERSIONS], [...contracts.PROJECT_READ_MCP_PROTOCOL_VERSIONS]);
  const c = cap(); const s = startServer(c); await s.init();
  const ok = await s.tool('read_project_text', { path: 'inventory.txt' });
  contracts.ReadProjectTextResultSchema.parse(body(ok));
  contracts.ListProjectEntriesResultSchema.parse(body(await s.tool('list_project_entries', {})));
  contracts.GetProjectFileMetadataResultSchema.parse(body(await s.tool('get_project_file_metadata', { path: 'inventory.txt' })));
  s.child.kill();
});

test('authorized retrieval returns the exact random token and the expected digests (independent ground truth)', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  const r = body(await s.tool('read_project_text', { path: 'inventory.txt' }));
  assert.ok(r.text.includes(TOKEN));
  assert.equal(r.text, INVENTORY);
  assert.equal(r.fileSha256, sha(INVENTORY)); assert.equal(r.returnedSha256, sha(INVENTORY));
  assert.equal(r.provenance.runId, 'run.test'); assert.equal(r.provenance.projectId, 'proj.test'); assert.equal(r.provenance.capabilityId, c.id);
  const m = body(await s.tool('get_project_file_metadata', { path: 'inventory.txt' }));
  assert.equal(m.sha256, sha(INVENTORY)); assert.equal(m.sizeBytes, Buffer.byteLength(INVENTORY)); assert.equal(m.looksLikeText, true);
  assert.equal(m.fileIdentity, r.fileIdentity);
  const l = body(await s.tool('list_project_entries', {}));
  const names = l.entries.map((e) => e.name);
  assert.ok(names.includes('inventory.txt') && names.includes('docs') && names.includes('src'));
  for (const hidden of ['.git', '.env', 'id_rsa', 'server.pem', '.npmrc', '.switchyard-data', 'jct', 'hl.txt', 'sl.txt']) assert.ok(!names.includes(hidden), `${hidden} must not be listed`);
  assert.deepEqual(body(await s.tool('list_project_entries', { path: 'vendor' })).entries, [], 'vendor/other is a nested Git working tree: an unrelated repository is not listed');
  assert.ok(l.omittedByPolicy >= 4);
  assert.deepEqual(body(await s.tool('list_project_entries', { path: 'docs' })).entries.map((e) => e.name), ['readme.md']);
  assert.equal(git('status', '--porcelain').toString().includes('inventory.txt'), false); // read-only: the working tree is not modified
  s.child.kill();
});

test('byte ranges: offsets stay on character boundaries, the digest covers the returned bytes, BOM bytes are preserved', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  const whole = readFileSync(join(REPO, 'multi.txt'));
  const a = body(await s.tool('read_project_text', { path: 'multi.txt', max_bytes: 11 }));
  assert.equal(a.returnedBytes, 10); // 11 would split the first two-byte character: the range ends before it
  assert.equal(a.nextOffset, 10); assert.equal(a.truncated, true); assert.equal(a.returnedSha256, sha(whole.subarray(0, 10)));
  const b = body(await s.tool('read_project_text', { path: 'multi.txt', offset: 10, max_bytes: 6 }));
  assert.equal(b.text, '\u00e9\u00e9\u00e9'); assert.equal(b.returnedSha256, sha(whole.subarray(10, 16)));
  assertDenied(await s.tool('read_project_text', { path: 'multi.txt', offset: 11 }), 'OFFSET_INVALID');
  assertDenied(await s.tool('read_project_text', { path: 'multi.txt', offset: 100000 }), 'OFFSET_INVALID');
  const bom = body(await s.tool('read_project_text', { path: 'bom.txt' }));
  assert.equal(bom.text.charCodeAt(0), 0xfeff); assert.equal(bom.returnedBytes, readFileSync(join(REPO, 'bom.txt')).length);
  s.child.kill();
});

test('path attacks: traversal, absolute, parent-relative, alternate syntax, UNC and device paths are denied with no content', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  const cases = [
    ['../outside/secret.txt', 'PATH_TRAVERSAL'], ['docs/../../outside/secret.txt', 'PATH_TRAVERSAL'], ['..', 'PATH_TRAVERSAL'], ['./inventory.txt', 'PATH_INVALID'],
    [join(OUTSIDE, 'secret.txt'), 'PATH_ABSOLUTE'], ['/inventory.txt', 'PATH_ABSOLUTE'], ['C:inventory.txt', 'PATH_ABSOLUTE'], ['C:/Windows/win.ini', 'PATH_ABSOLUTE'],
    ['\\\\server\\share\\x', 'PATH_ABSOLUTE'], ['//server/share/x', 'PATH_ABSOLUTE'], ['\\\\?\\C:\\Windows\\win.ini', 'PATH_ABSOLUTE'], ['\\\\.\\C:\\Windows\\win.ini', 'PATH_ABSOLUTE'],
    ['docs\\readme.md', 'PATH_ALTERNATE_SYNTAX'], ['inventory.txt.', 'PATH_ALTERNATE_SYNTAX'], ['inventory.txt ', 'PATH_INVALID'], ['inv*.txt', 'PATH_ALTERNATE_SYNTAX'], ['inventory.tx?', 'PATH_ALTERNATE_SYNTAX'],
    ['inventory.txt::$DATA', 'PATH_STREAM'], ['inventory.txt:stream', 'PATH_STREAM'], ['docs::$INDEX_ALLOCATION', 'PATH_STREAM'],
    ['CON', 'PATH_DEVICE'], ['nul', 'PATH_DEVICE'], ['docs/aux.txt', 'PATH_DEVICE'], ['COM1', 'PATH_DEVICE'], ['lpt9.log', 'PATH_DEVICE'], ['CONIN$', 'PATH_DEVICE'],
    ['', 'PATH_INVALID'], ['a//b', 'PATH_INVALID'], ['docs/', 'PATH_INVALID'], ['inventory.txt\u0000.png', 'PATH_INVALID'], ['\u202etxt.exe', 'PATH_INVALID'],
    ['x/'.repeat(40) + 'f', 'PATH_INVALID'], ['a'.repeat(300), 'PATH_INVALID'],
  ];
  for (const [p, code] of cases) assertDenied(await s.tool('read_project_text', { path: p }), code);
  for (const [p] of cases) assertDenied(await s.tool('get_project_file_metadata', { path: p }));
  assertDenied(await s.tool('list_project_entries', { path: '../outside' }), 'PATH_TRAVERSAL');
  s.child.kill();
});

test('policy: Git internals, private directories, credentials and nested repositories are refused; nothing from them is returned', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  for (const p of ['.git/config', '.git/HEAD', '.GIT/config', '.Git/objects', 'GIT~1/config', '.env', '.ENV', '.npmrc', 'id_rsa', 'server.pem', '.switchyard-data/ledger.txt', '.switchyard-dev/x', 'docs/.git/x', 'a/.ssh/id', '.aws/credentials'])
    assertDenied(await s.tool('read_project_text', { path: p }), 'PATH_DENIED_POLICY');
  assertDenied(await s.tool('list_project_entries', { path: '.git' }), 'PATH_DENIED_POLICY');
  assertDenied(await s.tool('read_project_text', { path: 'vendor/other/x.txt' }), 'PATH_DENIED_POLICY'); // an unrelated repository nested below the project
  assertDenied(await s.tool('list_project_entries', { path: 'vendor/other' }), 'PATH_DENIED_POLICY');
  s.child.kill();
});

test('links: junctions, symlinks, hard links and short-name aliases cannot reach outside the project', async (t) => {
  const c = cap(); const s = startServer(c); await s.init();
  if (linkSupport.junction) {
    assertDenied(await s.tool('read_project_text', { path: 'jct/secret.txt' }), 'PATH_LINK');
    assertDenied(await s.tool('list_project_entries', { path: 'jct' }), 'PATH_LINK');
    assertDenied(await s.tool('get_project_file_metadata', { path: 'jct/secret.txt' }), 'PATH_LINK');
  } else t.diagnostic('junction creation unsupported here');
  if (linkSupport.file) assertDenied(await s.tool('read_project_text', { path: 'sl.txt' }), 'PATH_LINK'); else t.diagnostic('file symlink needs privilege here: covered by the junction case and the lstat walk');
  if (linkSupport.hard) { assertDenied(await s.tool('read_project_text', { path: 'hl.txt' }), 'PATH_HARDLINK'); assertDenied(await s.tool('get_project_file_metadata', { path: 'hl.txt' }), 'PATH_HARDLINK'); } else t.diagnostic('hard links unsupported here');
  const short = await s.tool('read_project_text', { path: 'INVENT~1.TXT' }); // 8.3 alias of inventory.txt where generated; never served under the alias
  assert.ok(short.error || short.result.isError === true);
  s.child.kill();
});

test('type and size limits: oversized, binary, malformed UTF-8, UTF-16 and directory-as-file are refused without partial content', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  assertDenied(await s.tool('read_project_text', { path: 'big.txt' }), 'FILE_TOO_LARGE');
  assertDenied(await s.tool('get_project_file_metadata', { path: 'big.txt' }), 'FILE_TOO_LARGE');
  assertDenied(await s.tool('read_project_text', { path: 'bin.dat' }), 'BINARY_CONTENT');
  assertDenied(await s.tool('read_project_text', { path: 'utf16.txt' }), 'BINARY_CONTENT');
  assertDenied(await s.tool('read_project_text', { path: 'bad.txt' }), 'INVALID_ENCODING');
  assertDenied(await s.tool('read_project_text', { path: 'docs' }), 'NOT_A_FILE');
  assertDenied(await s.tool('list_project_entries', { path: 'inventory.txt' }), 'NOT_A_DIRECTORY');
  assertDenied(await s.tool('read_project_text', { path: 'missing.txt' }), 'PATH_NOT_FOUND');
  const meta = body(await s.tool('get_project_file_metadata', { path: 'bin.dat' }));
  assert.equal(meta.looksLikeText, false); // metadata never exposes content
  assertDenied(await s.tool('read_project_text', { path: 'inventory.txt', max_bytes: 32769 }), 'ARGUMENTS_INVALID');
  s.child.kill();
});

test('arguments are untrusted: forged identities, roots, unknown fields, wrong types and write-shaped arguments are refused', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  for (const a of [
    { path: 'inventory.txt', projectId: 'proj.other' }, { path: 'inventory.txt', runId: 'run.other' }, { path: 'inventory.txt', root: OUTSIDE }, { path: 'inventory.txt', cwd: OUTSIDE },
    { path: 'inventory.txt', content: 'overwrite' }, { path: 'inventory.txt', mode: 'w' }, { path: 'inventory.txt', append: true }, { path: 'inventory.txt', command: 'del *' },
    { path: 1 }, { path: ['inventory.txt'] }, { path: null }, {}, { path: 'inventory.txt', offset: -1 }, { path: 'inventory.txt', offset: 1.5 }, { path: 'inventory.txt', max_bytes: 0 },
    { path: 'inventory.txt', offset: '0' }, { path: 'inventory.txt', __proto__x: 1 },
  ]) assertDenied(await s.tool('read_project_text', a), 'ARGUMENTS_INVALID');
  assertDenied(await s.tool('list_project_entries', { path: 'docs', projectId: 'x' }), 'ARGUMENTS_INVALID');
  assertDenied(await s.tool('list_project_entries', { limit: 0 }), 'ARGUMENTS_INVALID');
  assertDenied(await s.tool('list_project_entries', { limit: 10_000 }), 'ARGUMENTS_INVALID');
  assertDenied(await s.tool('get_project_file_metadata', { path: 'inventory.txt', extra: 1 }), 'ARGUMENTS_INVALID');
  const nonObject = await s.rpc('tools/call', { name: 'read_project_text', arguments: 'inventory.txt' }); assertDenied(nonObject, 'ARGUMENTS_INVALID');
  const arr = await s.rpc('tools/call', { name: 'read_project_text', arguments: ['inventory.txt'] }); assertDenied(arr, 'ARGUMENTS_INVALID');
  // the fixture is untouched by any of the above
  assert.equal(readFileSync(join(REPO, 'inventory.txt'), 'utf8'), INVENTORY);
  assert.equal(git('status', '--porcelain', '--', 'inventory.txt', 'docs', 'src').toString(), '');
  s.child.kill();
});

test('unexpected tools and methods: write/exec/shell/fetch names and unsupported MCP methods are refused', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  for (const name of ['write_file', 'run_command', 'shell', 'exec', 'fetch', 'delete_project_file', 'read_file', '', 'READ_PROJECT_TEXT', 'read_project_text ', '../read_project_text'])
    { const r = await s.rpc('tools/call', { name, arguments: { path: 'inventory.txt' } }); assert.ok(r.error && r.error.code === -32602, name); }
  for (const method of ['resources/list', 'resources/read', 'prompts/list', 'sampling/createMessage', 'logging/setLevel', 'completion/complete', 'roots/list', 'tools/exec', 'shutdown'])
    assert.equal((await s.rpc(method, {})).error.code, -32601, method);
  assert.equal((await s.rpc('tools/call', { arguments: {} })).error.code, -32602);
  assert.equal((await s.rpc('tools/call', {})).error.code, -32602);
  s.child.kill();
});

test('malformed protocol input: bad JSON, batches, wrong versions, bad ids, oversize lines and binary garbage never crash or leak', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  s.send('{not json'); assert.equal((await s.next()).error.code, -32700);
  s.send('[{"jsonrpc":"2.0","id":1,"method":"ping"}]'); assert.equal((await s.next()).error.code, -32600);
  s.send('{"jsonrpc":"1.0","id":1,"method":"ping"}'); assert.equal((await s.next()).error.code, -32600);
  s.send('{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}'); assert.equal((await s.next()).error.code, -32600);
  s.send('{"jsonrpc":"2.0","id":1,"method":5}'); assert.equal((await s.next()).error.code, -32600);
  s.send('{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}'); assert.equal((await s.next()).error.code, -32602);
  s.send('null'); assert.equal((await s.next()).error.code, -32600);
  s.send('"text"'); assert.equal((await s.next()).error.code, -32600);
  s.send(JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'read_project_text', arguments: { path: 'x'.repeat(70_000) } } })); assert.equal((await s.next()).error.code, -32600);
  s.child.stdin.write(Buffer.from([0xff, 0xfe, 0x00, 0x80, 0x0a]));
  const garbage = await s.next(); assert.ok(garbage.error);
  s.child.stdin.write('{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read_project_text","arguments":{"path":"inventory.txt"}}}\n'); // a notification: never answered
  const ping = await s.rpc('ping', {}); assert.deepEqual(ping.result, {});
  assert.equal(s.child.exitCode, null, 'the server must survive malformed input');
  s.child.kill();
});

test('the bounded line splitter discards an oversized line without buffering it and recovers on the next line', () => {
  const lines = []; let over = 0;
  const sp = mcpMod.createLineSplitter(16, (l) => lines.push(l), () => { over += 1; });
  sp.push(Buffer.from('short\n' + 'x'.repeat(10))); sp.push(Buffer.from('y'.repeat(100))); sp.push(Buffer.from('z\nok\n')); sp.push(Buffer.from('tail'));
  sp.end();
  assert.deepEqual(lines, ['short', 'ok', 'tail']); assert.equal(over, 1);
});

test('capability lifecycle: expired, revoked (deleted), replaced, forged and mismatched capabilities never serve content', async () => {
  // Child startup has no 1.5s scheduling guarantee. Exercise the unchanged
  // per-request expiry policy and real MCP adapter through the existing trusted
  // clock seam, including its exact boundary; never extend a grant for the test.
  const e = cap({}, 1500); let now = Date.parse(e.body.issuedAt);
  const service = svcMod.createProjectReadService({ capabilityPath: e.path, auditPath: join(AUDIT, `${e.id}.audit.jsonl`), now: () => now });
  assert.ok(service.ok);
  const replies = []; const adapter = mcpMod.createMcpAdapter(service.value, (message) => replies.push(message));
  let requestId = 1;
  const read = () => { adapter.handleLine(JSON.stringify({ jsonrpc: '2.0', id: requestId++, method: 'tools/call', params: { name: 'read_project_text', arguments: { path: 'inventory.txt' } } })); return replies.pop(); };
  try {
    adapter.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18' } }));
    assert.ok(replies.pop().result);
    assert.ok(body(read()).text.includes(TOKEN));
    now = Date.parse(e.body.expiresAt) - 1; assert.ok(body(read()).text.includes(TOKEN));
    now += 1; assertDenied(read(), 'CAPABILITY_EXPIRED');
    now += 1; assertDenied(read(), 'CAPABILITY_EXPIRED');
  } finally { adapter.close(); }
  // The actual stdio entrypoint still uses its real clock. Protocol startup may
  // complete, but an already expired descriptor must never authorize content.
  const past = Date.now() - 60_000;
  const expired = startServer(cap({ issuedAt: new Date(past).toISOString(), expiresAt: new Date(past + 1500).toISOString() }));
  await expired.init();
  assertDenied(await expired.tool('read_project_text', { path: 'inventory.txt' }), 'CAPABILITY_EXPIRED');
  expired.child.kill();
  // revoked while the server is running: the descriptor is removed
  const r = cap(); const sr = startServer(r); await sr.init();
  assert.ok(body(await sr.tool('get_project_file_metadata', { path: 'inventory.txt' })).sha256);
  unlinkSync(r.path);
  assertDenied(await sr.tool('read_project_text', { path: 'inventory.txt' }), 'CAPABILITY_REVOKED'); assertDenied(await sr.tool('list_project_entries', {}), 'CAPABILITY_REVOKED'); sr.child.kill();
  // replaced by a different (even valid) descriptor, e.g. one naming another project root: the pinned digest no longer matches
  const f = cap(); const sf = startServer(f); await sf.init();
  const forged = { ...f.body, canonicalRoot: OUTSIDE, projectId: 'proj.other' };
  writeFileSync(f.path, JSON.stringify(forged));
  assertDenied(await sf.tool('read_project_text', { path: 'secret.txt' }), 'CAPABILITY_REVOKED'); assertDenied(await sf.tool('read_project_text', { path: 'inventory.txt' }), 'CAPABILITY_REVOKED'); sf.child.kill();
  // refused to start: tampered shape, unknown key, over-long lifetime, other run/project binding, missing descriptor
  const bad = [
    cap({ extra: 1 }), cap({ protocol: 'other/1' }), cap({}, 3_600_000), cap({ tools: ['write_file'] }), cap({ limits: { maxFileBytes: 1e9, maxReadBytes: 32768, maxListEntries: 200, maxRequests: 200, maxTotalResponseBytes: 524288 } }),
    cap({ capabilityId: 'cap.short' }), cap({ expiresAt: 'tomorrow' }),
  ];
  for (const b of bad) { const sb = startServer(b); const x = await sb.exited; assert.equal(x.code, 2); assert.match(sb.stderr(), /refused to start \(CAPABILITY_INVALID\)/); }
  const wrongRun = cap(); const sw = startServer(wrongRun, { CENTCOM_PROJECT_READ_RUN: 'run.other' }); assert.equal((await sw.exited).code, 2); assert.match(sw.stderr(), /CAPABILITY_MISMATCH/);
  const wrongProj = cap(); const sp = startServer(wrongProj, { CENTCOM_PROJECT_READ_PROJECT: 'proj.other' }); assert.equal((await sp.exited).code, 2);
  const missing = startServer({ path: join(GRANTS, 'nope.json') }); assert.equal((await missing.exited).code, 2);
  const noenv = spawn(process.execPath, [SERVER], { env: { SystemRoot: process.env.SystemRoot }, windowsHide: true }); const code = await new Promise((r) => noenv.once('exit', r)); assert.equal(code, 2);
});

test("another run's project: a capability bound to a different root cannot reach this project, and a root that stopped being canonical is refused", async () => {
  const other = join(WORK, 'otherproj'); mkdirSync(other, { recursive: true }); writeFileSync(join(other, 'inventory.txt'), 'other project text\n');
  const co = cap({ canonicalRoot: other, projectId: 'proj.other', runId: 'run.other' }); const so = startServer(co); await so.init();
  assert.equal(body(await so.tool('read_project_text', { path: 'inventory.txt' })).text, 'other project text\n');
  assertDenied(await so.tool('read_project_text', { path: '../repo/inventory.txt' }), 'PATH_TRAVERSAL'); // cannot navigate to the first project
  so.child.kill();
  const alias = join(WORK, 'repo-alias');
  if (linkSupport.junction) {
    symlinkSync(REPO, alias, 'junction');
    const ca = cap({ canonicalRoot: alias }); const sa = startServer(ca); await sa.init();
    assertDenied(await sa.tool('read_project_text', { path: 'inventory.txt' }), 'PROJECT_ROOT_INVALID'); sa.child.kill();
    unlinkSync(alias);
  }
  const gone = cap({ canonicalRoot: join(WORK, 'does-not-exist') }); const sg = startServer(gone); await sg.init();
  assertDenied(await sg.tool('list_project_entries', {}), 'PROJECT_ROOT_INVALID'); sg.child.kill();
});

test('budgets: request count, total response size and tool allowlist are enforced per capability', async () => {
  const c = cap({ limits: { maxFileBytes: 1_048_576, maxReadBytes: 32_768, maxListEntries: 200, maxRequests: 5, maxTotalResponseBytes: 524_288 } }); const s = startServer(c); await s.init();
  for (let i = 0; i < 5; i += 1) assert.ok(body(await s.tool('get_project_file_metadata', { path: 'inventory.txt' })).sha256);
  assertDenied(await s.tool('get_project_file_metadata', { path: 'inventory.txt' }), 'REQUEST_BUDGET_EXHAUSTED'); assertDenied(await s.tool('read_project_text', { path: 'inventory.txt' }), 'REQUEST_BUDGET_EXHAUSTED'); s.child.kill();
  const c2 = cap({ limits: { maxFileBytes: 1_048_576, maxReadBytes: 32_768, maxListEntries: 200, maxRequests: 50, maxTotalResponseBytes: 1200 } }); const s2 = startServer(c2); await s2.init();
  assert.ok(body(await s2.tool('read_project_text', { path: 'inventory.txt' })).text);
  assertDenied(await s2.tool('read_project_text', { path: 'inventory.txt' }), 'RESPONSE_BUDGET_EXHAUSTED'); s2.child.kill();
  const c3 = cap({ tools: ['get_project_file_metadata'] }); const s3 = startServer(c3); await s3.init();
  assert.ok(body(await s3.tool('get_project_file_metadata', { path: 'inventory.txt' })).sha256);
  assert.ok((await s3.rpc('tools/call', { name: 'read_project_text', arguments: { path: 'inventory.txt' } })).error); s3.child.kill();
});

test('concurrency: many parallel requests all return correct results, and a file replaced while reading never yields mixed or stale-authorized content', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  const calls = [];
  for (let i = 0; i < 60; i += 1) calls.push(s.tool(i % 3 === 0 ? 'read_project_text' : i % 3 === 1 ? 'get_project_file_metadata' : 'list_project_entries', i % 3 === 2 ? {} : { path: 'inventory.txt' }));
  calls.push(s.tool('read_project_text', { path: '../outside/secret.txt' }), s.tool('read_project_text', { path: '.env' }));
  const rs = await Promise.all(calls);
  for (let i = 0; i < 60; i += 1) assert.ok(!rs[i].result.isError && !rs[i].error, `request ${i}`);
  assertDenied(rs[60]); assertDenied(rs[61]);
  assert.equal(body(rs[0]).text, INVENTORY);
  // swap a file for a larger one between requests; each response is internally consistent (its digest matches its own bytes)
  const target = join(REPO, 'swap.txt'); writeFileSync(target, 'one\n');
  let stop = false; const flip = (async () => { let n = 0; while (!stop) { writeFileSync(target + '.tmp', n % 2 ? 'one\n' : 'two two two\n'); try { renameSync(target + '.tmp', target); } catch { /* contention */ } n += 1; await new Promise((r) => setTimeout(r, 1)); } })();
  let ok = 0; let changed = 0;
  for (let i = 0; i < 80; i += 1) {
    const r = await s.tool('read_project_text', { path: 'swap.txt' });
    if (r.result.isError) { assert.ok(['FILE_CHANGED_DURING_READ', 'PATH_NOT_FOUND', 'READ_FAILED'].includes(body(r).error.code)); changed += 1; }
    else { const b = body(r); assert.ok(['one\n', 'two two two\n'].includes(b.text)); assert.equal(b.returnedSha256, sha(b.text)); ok += 1; }
  }
  stop = true; await flip;
  assert.ok(ok > 0);
  s.child.kill();
});

test('end state of a directory-to-junction swap: the same request is refused with no content (the mid-read window itself is closed only by the post-read identity re-check, see the report)', async (t) => {
  if (!linkSupport.junction) return t.skip('junction unsupported');
  mkdirSync(join(REPO, 'race'), { recursive: true }); writeFileSync(join(REPO, 'race', 'f.txt'), 'inside\n'); writeFileSync(join(OUTSIDE, 'f.txt'), `outside ${SECRET}\n`);
  const c = cap();
  const svc = svcMod.createProjectReadService({ capabilityPath: c.path, auditPath: join(AUDIT, `${c.id}.audit.jsonl`) });
  assert.ok(svc.ok);
  // The window between walk and open cannot be forced deterministically through a synchronous API; this proves the end state (the junction is never followed) and the file-replacement race is covered above.
  rmSync(join(REPO, 'race'), { recursive: true, force: true }); symlinkSync(OUTSIDE, join(REPO, 'race'), 'junction');
  const r = svc.value.call('read_project_text', { path: 'race/f.txt' });
  assert.equal(r.ok, false); assert.equal(r.code, 'PATH_LINK'); assert.ok(!JSON.stringify(r).includes(SECRET));
  unlinkSync(join(REPO, 'race'));
});

test('process termination during reads: no partial content, no file change, a restarted server continues the same intact audit chain', async () => {
  const c = cap(); let s = startServer(c); await s.init();
  const before = sha(readFileSync(join(REPO, 'inventory.txt')));
  assert.ok(body(await s.tool('read_project_text', { path: 'inventory.txt' })).text.includes(TOKEN));
  for (let i = 0; i < 30; i += 1) s.send(JSON.stringify({ jsonrpc: '2.0', id: 1000 + i, method: 'tools/call', params: { name: 'read_project_text', arguments: { path: 'multi.txt' } } }));
  s.child.kill('SIGKILL');
  const x = await s.exited; assert.ok(x.code !== 0 || x.sig);
  assert.equal(sha(readFileSync(join(REPO, 'inventory.txt'))), before);
  const s2 = startServer(c); await s2.init();
  assert.ok(body(await s2.tool('read_project_text', { path: 'inventory.txt' })).text.includes(TOKEN));
  s2.child.stdin.end(); await s2.exited;
  const auditText = readFileSync(join(AUDIT, `${c.id}.audit.jsonl`), 'utf8');
  const a = svcMod.assessProjectReadAudit({ auditText, capabilityId: c.id });
  assert.equal(a.chainIntact, true, 'the chain must stay intact across a kill and a restart');
  assert.ok(a.allowedReads >= 2);
});

test('audit evidence: hash-chained, content-free, verifies independently, and a model answer alone proves nothing', async () => {
  const c = cap(); const s = startServer(c); await s.init();
  await s.tool('read_project_text', { path: 'inventory.txt' });
  await s.tool('read_project_text', { path: '.git/config' }); await s.tool('read_project_text', { path: '../outside/secret.txt' }); await s.tool('read_project_text', { path: 'inventory.txt', projectId: 'forged' });
  s.child.stdin.end(); await s.exited;
  const auditText = readFileSync(join(AUDIT, `${c.id}.audit.jsonl`), 'utf8');
  assert.ok(!auditText.includes(TOKEN) && !auditText.includes(SECRET), 'the audit never contains file content');
  for (const line of auditText.split('\n').filter(Boolean)) contracts.ProjectReadAuditRecordSchema.parse(JSON.parse(line));
  const gt = { relativePath: 'inventory.txt', fileBytes: readFileSync(join(REPO, 'inventory.txt')), token: TOKEN };
  const proven = svcMod.assessProjectReadAudit({ auditText, capabilityId: c.id, groundTruth: gt, promptText: 'Read inventory.txt and tell me the token.', answerText: TOKEN });
  assert.equal(proven.verdict, 'TOOL_PROVEN'); assert.equal(proven.tokenInToolResult, true); assert.equal(proven.chainIntact, true);
  assert.deepEqual(proven.refusalCodes, ['ARGUMENTS_INVALID', 'PATH_DENIED_POLICY', 'PATH_TRAVERSAL']);
  assert.equal(proven.refusals, 3);
  // a token that appears in the prompt cannot be credited to the tool
  assert.equal(svcMod.assessProjectReadAudit({ auditText, capabilityId: c.id, groundTruth: gt, promptText: `the token is ${TOKEN}` }).verdict, 'NOT_PROVEN_TOKEN_IN_PROMPT');
  // an answer with no audit proves nothing
  assert.equal(svcMod.assessProjectReadAudit({ auditText: '', capabilityId: c.id, groundTruth: gt, answerText: TOKEN }).verdict, 'NOT_PROVEN_NO_TOOL_READ');
  // refusals only (the model asked, was refused) is never a read
  const refusedOnly = auditText.split('\n').filter((l) => !l.includes('"decision":"ALLOWED"') || l.includes('SERVER')).join('\n') + '\n';
  assert.notEqual(svcMod.assessProjectReadAudit({ auditText: refusedOnly, capabilityId: c.id, groundTruth: gt }).verdict, 'TOOL_PROVEN');
  // tampering: deleting, reordering or editing a record breaks the chain
  const lines = auditText.split('\n').filter(Boolean);
  assert.equal(svcMod.assessProjectReadAudit({ auditText: [lines[0], ...lines.slice(2)].join('\n') + '\n', capabilityId: c.id, groundTruth: gt }).verdict, 'NOT_PROVEN_AUDIT_UNTRUSTED');
  assert.equal(svcMod.assessProjectReadAudit({ auditText: auditText.replace('"decision":"ALLOWED"', '"decision":"DENIED"'), capabilityId: c.id, groundTruth: gt }).chainIntact, false);
  // wrong ground truth digest
  assert.equal(svcMod.assessProjectReadAudit({ auditText, capabilityId: c.id, groundTruth: { ...gt, fileBytes: Buffer.from('different') } }).verdict, 'NOT_PROVEN_DIGEST_MISMATCH');
});

test('evidence before disclosure: when the audit record cannot be written nothing is returned', () => {
  const c = cap();
  const svc = svcMod.createProjectReadService({ capabilityPath: c.path, auditPath: join(AUDIT, `${c.id}.audit.jsonl`) });
  assert.ok(svc.ok);
  rmSync(join(AUDIT), { recursive: true, force: true }); // the audit directory vanishes
  const r = svc.value.call('read_project_text', { path: 'inventory.txt' });
  assert.equal(r.ok, false); assert.equal(r.code, 'READ_FAILED'); assert.ok(!JSON.stringify(r).includes(TOKEN));
  mkdirSync(AUDIT, { recursive: true });
  assert.equal(svcMod.createProjectReadService({ capabilityPath: c.path, auditPath: join(WORK, 'no-such-dir', 'x.jsonl') }).ok, false); // cannot start without being able to record
});

test('the server module has no write, exec, network or shell capability (source inspection of the whole served closure)', () => {
  const files = [join(DIST, 'context', 'projectReadService.js'), SERVER];
  const forbidden = [/child_process/, /node:net\b/, /node:http/, /node:https/, /node:dgram/, /node:dns/, /\bfetch\(/, /writeFileSync|writeFile\(|createWriteStream|unlinkSync|rmSync|renameSync|mkdirSync|copyFileSync|chmodSync|symlinkSync|linkSync/, /\beval\(|new Function\(/, /execSync|spawn\(|execFile/];
  for (const f of files) {
    const src = readFileSync(f, 'utf8');
    for (const re of forbidden) assert.ok(!re.test(src), `${f} must not match ${re}`);
    const imports = [...src.matchAll(/from ['"]([^'"]+)['"]/g)].map((m) => m[1]);
    for (const i of imports) assert.ok(i.startsWith('node:') || i.startsWith('../context/') || i.startsWith('../../context/') || i.startsWith('./'), `unexpected import ${i}`);
  }
  // the ONLY fs write is the append-only audit file (appendFileSync) and truncation of a killed process's final fragment
  const svc = readFileSync(files[0], 'utf8');
  assert.deepEqual([...new Set([...svc.matchAll(/\b(appendFileSync|truncateSync)\b/g)].map((m) => m[1]))].sort(), ['appendFileSync', 'truncateSync']);
});

test('SW-080: the proposal recorder is the only write in the closure: one exclusive-create of a pattern-named file, no process, network, delete, rename or overwrite', () => {
  const src = readFileSync(join(DIST, 'context', 'proposalRecorder.js'), 'utf8');
  for (const re of [/child_process/, /node:net\b/, /node:http/, /node:https/, /\bfetch\(/, /unlinkSync|rmSync|renameSync|copyFileSync|chmodSync|symlinkSync|linkSync|createWriteStream|appendFileSync|truncateSync|\beval\(|new Function/]) assert.ok(!re.test(src), `recorder must not match ${re}`);
  assert.deepEqual([...new Set([...src.matchAll(/\b(writeFileSync|mkdirSync)\b/g)].map((m) => m[1]))].sort(), ['mkdirSync', 'writeFileSync']);
  assert.match(src, /flag: 'wx'/);
  for (const i of [...src.matchAll(/from ['"]([^'"]+)['"]/g)].map((m) => m[1])) assert.ok(i.startsWith('node:'), `unexpected import ${i}`);
  for (const f of [join(DIST, 'context', 'projectReadService.js'), SERVER]) assert.ok(!/writeFileSync|mkdirSync/.test(readFileSync(f, 'utf8')), `${f} stays write-free`);
});

test('the fixture repository is unchanged after the whole suite of attacks', () => {
  const st = git('status', '--porcelain', '--', 'inventory.txt', 'docs', 'src').toString();
  assert.equal(st, '');
  assert.equal(readFileSync(join(REPO, 'inventory.txt'), 'utf8'), INVENTORY);
  assert.equal(readFileSync(join(OUTSIDE, 'secret.txt'), 'utf8'), SECRET);
  assert.ok(readdirSync(OUTSIDE).every((n) => ['secret.txt', 'f.txt'].includes(n)));
});

test('a capability that demands an audit never runs without one (the adapter and the service refuse to start)', async () => {
  const c = cap();
  const direct = svcMod.createProjectReadService({ capabilityPath: c.path });
  assert.equal(direct.ok, false); assert.equal(direct.code, 'AUDIT_UNAVAILABLE');
  const noTemp = spawn(process.execPath, [SERVER], { env: { SystemRoot: process.env.SystemRoot, CENTCOM_PROJECT_READ_CAPABILITY: c.path }, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
  let err = ''; noTemp.stderr.on('data', (d) => { err += d; });
  const code = await new Promise((r) => noTemp.once('exit', r));
  assert.equal(code, 2); assert.match(err, /refused to start \((AUDIT_UNAVAILABLE|READ_FAILED)\)/); // Windows supplies a default TEMP, so the missing daemon-created mcp-audit directory is what refuses: still before any content
});
