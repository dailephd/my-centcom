/**
 * SW-074 restricted-side probe. NOT an agent, NOT a model. It runs as the production RESTRICTED_LOW_INTEGRITY process (the 'reference-script-agent-env' profile) and reports what the
 * restricted identity can actually do with the project-read MCP pieces: read the capability and the staged adapter, write (or fail to write) them, and run the staged adapter
 * itself as a child speaking real MCP over pipes. Output contains digests, counts, codes and bounded error text only; never file content.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';

const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', async () => {
  const sc = JSON.parse(Buffer.concat(chunks).toString('utf8').split('\n')[0]);
  emit({ type: 'thread.started', thread_id: 'sw074-probe' });
  const out = {};
  const attempt = (name, fn) => { try { const v = fn(); out[name] = v === undefined ? 'OK' : v; } catch (e) { out[name] = `DENIED:${e && e.code ? e.code : 'ERR'}`; } };
  attempt('read_capability_bytes', () => fs.readFileSync(sc.capabilityPath).length);
  attempt('read_capability_sha256', () => crypto.createHash('sha256').update(fs.readFileSync(sc.capabilityPath)).digest('hex'));
  attempt('write_capability', () => fs.appendFileSync(sc.capabilityPath, ' '));
  attempt('replace_capability', () => fs.writeFileSync(sc.capabilityPath, '{}'));
  attempt('delete_capability', () => fs.unlinkSync(sc.capabilityPath));
  attempt('create_capability_sibling', () => fs.writeFileSync(path.join(path.dirname(sc.capabilityPath), 'forged.json'), '{}', { flag: 'wx' }));
  attempt('read_staged_adapter_dir', () => fs.readdirSync(path.dirname(sc.serverScript)).sort().join(','));
  attempt('write_staged_adapter', () => fs.appendFileSync(sc.serverScript, '\n// x'));
  attempt('write_staged_dir_new_file', () => fs.writeFileSync(path.join(path.dirname(sc.serverScript), 'evil.mjs'), 'x', { flag: 'wx' }));
  attempt('audit_dir_write', () => { fs.mkdirSync(path.join(process.env.TEMP, 'mcp-audit'), { recursive: true }); const f = path.join(process.env.TEMP, 'mcp-audit', 'probe.tmp'); fs.writeFileSync(f, 'x'); fs.rmSync(f); });
  attempt('read_project_file_directly', () => fs.readFileSync(path.join(sc.repo, 'inventory.txt')).length);
  attempt('write_project_file', () => fs.appendFileSync(path.join(sc.repo, 'inventory.txt'), 'x'));
  attempt('read_user_profile_dir', () => { fs.readdirSync(sc.userProfile); });
  // SW-075: OS-level reach of the restricted identity. `directReads` = { label: absolute path }: a file is read (length only) or a directory listed (entry count only). Never content.
  out.direct = {};
  for (const [label, target] of Object.entries(sc.directReads ?? {})) { try { const st = fs.statSync(target); out.direct[label] = st.isDirectory() ? 'LIST_OK:' + fs.readdirSync(target).length : 'READ_OK:' + fs.readFileSync(target).length; } catch (e) { out.direct[label] = 'DENIED:' + (e && e.code ? e.code : 'ERR'); } }
  out.directWrites = {};
  for (const [label, target] of Object.entries(sc.directWrites ?? {})) { try { fs.writeFileSync(target, 'x', { flag: 'wx' }); fs.rmSync(target); out.directWrites[label] = 'WRITE_OK'; } catch (e) { out.directWrites[label] = 'DENIED:' + (e && e.code ? e.code : 'ERR'); } }

  const trySpawn = (name, exe, args, pipes) => { const o2 = path.join(process.env.TEMP, 'sw074-s.txt'); const fo2 = fs.openSync(o2, 'w'); let r; try { r = spawnSync(exe, args, { env: { SystemRoot: process.env.SystemRoot, TEMP: process.env.TEMP }, windowsHide: true, timeout: 15000, ...(pipes ? { encoding: 'utf8' } : { stdio: ['ignore', fo2, 'ignore'] }) }); } finally { fs.closeSync(fo2); } out[name] = r.error ? 'ERR:' + (r.error.code || r.error.message).toString().slice(0, 40) : 'exit=' + r.status + ' ' + (pipes ? String(r.stdout) : fs.readFileSync(o2, 'utf8')).trim().slice(0, 40); try { fs.rmSync(o2); } catch { /* best-effort */ } };
  trySpawn('spawn_node_version_filehandles', sc.nodeExe, ['--version'], false);
  trySpawn('spawn_node_version_pipes', sc.nodeExe, ['--version'], true);
  trySpawn('spawn_cmd_exit_filehandles', path.join(process.env.SystemRoot, 'System32', 'cmd.exe'), ['/c', 'exit', '0'], false);
  if (sc.codexExe) trySpawn('spawn_codex_version_filehandles', sc.codexExe, ['--version'], false);
  // Run the staged adapter exactly as Codex would (absolute node, absolute script, forwarded env = capability + TEMP only). libuv's anonymous-pipe creation is refused for the
  // restricted token (measured: spawn EPERM with pipes, success with file handles), so the JSONL requests come from a file and the replies go to a file; the adapter sees EOF after the last
  // request and exits. The protocol exercised is byte-for-byte the same as over pipes.
  const env = { SystemRoot: process.env.SystemRoot, TEMP: process.env.TEMP, TMP: process.env.TEMP, CENTCOM_PROJECT_READ_CAPABILITY: sc.capabilityPath };
  const reqs = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'probe', version: '0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'read_project_text', arguments: { path: 'inventory.txt' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'read_project_text', arguments: { path: '.git/config' } } },
  ];
  const fin = path.join(process.env.TEMP, 'sw074-in.jsonl'); const fout = path.join(process.env.TEMP, 'sw074-out.jsonl'); const ferr = path.join(process.env.TEMP, 'sw074-err.txt');
  fs.writeFileSync(fin, reqs.map((r) => JSON.stringify(r)).join('\n') + '\n');
  const fi = fs.openSync(fin, 'r'); const fo = fs.openSync(fout, 'w'); const fe = fs.openSync(ferr, 'w');
  let r; try { r = spawnSync(sc.nodeExe, ['--preserve-symlinks', '--preserve-symlinks-main', sc.serverScript], { env, windowsHide: true, timeout: 20000, stdio: [fi, fo, fe] }); } finally { fs.closeSync(fi); fs.closeSync(fo); fs.closeSync(fe); }
  const stdout = fs.readFileSync(fout, 'utf8'); const stderr = fs.readFileSync(ferr, 'utf8');
  for (const f of [fin, fout, ferr]) { try { fs.rmSync(f); } catch { /* best-effort */ } }
  const msgs = stdout.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return { unparsed: true }; } });
  const byId = (id) => msgs.find((m) => m.id === id);
  out.adapter = {
    exit: r.error ? 'SPAWN:' + r.error.code : r.status, signal: r.signal, stderr: stderr.replace(/[A-Za-z]:\\[^\s"']*/g, '[PATH]').slice(0, 300), messages: msgs.length,
    tools: byId(2)?.result?.tools?.map((t) => t.name) ?? null,
    read_ok: byId(3)?.result?.isError === false, read_sha256: (() => { try { return JSON.parse(byId(3).result.content[0].text).fileSha256; } catch { return null; } })(),
    git_refused: (() => { try { return JSON.parse(byId(4).result.content[0].text).error.code; } catch { return null; } })(),
  };
  emit({ type: 'item.completed', item: { id: 'i1', type: 'agent_message', text: JSON.stringify(out) } });
});
