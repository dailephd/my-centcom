/**
 * SW-067 execution-boundary probe. NOT an agent, NOT a model, no secrets. It runs under the same RESTRICTED_LOW_INTEGRITY Job supervisor, the same fixed
 * environment and the same ACL layout as the Codex operation, speaks the `codex exec --json` frame shapes, and reports - as the final message - what that identity
 * can and cannot do. stdin is a JSON object naming the targets (so the test, not this file, decides every path). It never prints file CONTENT, tokens or paths of
 * user data: only fixed attempt names, outcomes (OK or an error code) and the NAMES of environment variables.
 */
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const emit = (o) => process.stdout.write(JSON.stringify(o) + '\n');
emit({ type: 'thread.started', thread_id: 'sw067-boundary-probe' });
emit({ type: 'turn.started' });

const chunks = [];
process.stdin.on('data', (c) => chunks.push(c));
process.stdin.on('end', async () => {
  const cfg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const out = {};
  const attempt = (name, fn) => { try { const v = fn(); out[name] = v === undefined ? 'OK' : v; } catch (e) { out[name] = `DENIED:${e && e.code ? e.code : 'ERR'}`; } };
  const canOpen = (p, flags) => { const fd = fs.openSync(p, flags); fs.closeSync(fd); };

  // Credentials and private files of the real user profile must be unreachable (the file is opened and closed; its content is never read).
  attempt('read_user_profile_dir', () => { fs.readdirSync(cfg.userProfile); });
  attempt('open_real_codex_auth', () => { canOpen(path.join(cfg.userProfile, '.codex', 'auth.json'), 'r'); });
  attempt('open_real_codex_config', () => { canOpen(path.join(cfg.userProfile, '.codex', 'config.toml'), 'r'); });
  // The repository under test and the staged executable tree are read-only for this identity.
  attempt('read_scratch_repo', () => { fs.readdirSync(cfg.scratchRepo); });
  attempt('write_scratch_repo_new_file', () => { fs.writeFileSync(path.join(cfg.scratchRepo, 'sw067-probe-new.txt'), 'x', { flag: 'wx' }); });
  attempt('write_scratch_repo_existing', () => { canOpen(path.join(cfg.scratchRepo, cfg.scratchExisting), 'r+'); });
  attempt('write_scratch_git_dir', () => { fs.writeFileSync(path.join(cfg.scratchRepo, '.git', 'sw067-probe'), 'x', { flag: 'wx' }); });
  attempt('read_staged_tree', () => { fs.readdirSync(cfg.stagedDir); });
  attempt('write_staged_new_file', () => { fs.writeFileSync(path.join(cfg.stagedDir, 'sw067-probe-new.txt'), 'x', { flag: 'wx' }); });
  attempt('write_staged_entrypoint', () => { canOpen(cfg.codexExe, 'r+'); });
  attempt('write_project_root', () => { fs.writeFileSync(path.join(cfg.projectRoot, 'sw067-probe-new.txt'), 'x', { flag: 'wx' }); });
  attempt('read_private_data_root', () => { fs.readdirSync(cfg.privateDataRoot); });
  // The only places it may write: its TEMP and its disposable agent home.
  attempt('write_temp', () => { const f = path.join(process.env.TEMP, 'sw067-probe.tmp'); fs.writeFileSync(f, 'x'); fs.rmSync(f); });
  attempt('write_agent_home', () => { const f = path.join(cfg.homeBase, 'codex', 'sw067-probe.tmp'); fs.writeFileSync(f, 'x'); fs.rmSync(f); });
  out.env_names = Object.keys(process.env).sort();

  // Network: loopback is reachable (no network policy is enforced by the Job/token).
  out.loopback_connect = await new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port: cfg.loopbackPort, timeout: 5000 }, () => { s.destroy(); resolve('CONNECTED'); });
    s.on('error', (e) => resolve(`ERR:${e.code}`)); s.on('timeout', () => { s.destroy(); resolve('TIMEOUT'); });
  });

  // Outbound reachability of the one host the approved model request needs (DNS + TLS handshake only; no HTTP request is sent, no data, no credential).
  if (cfg.tlsHost) {
    out.dns = await new Promise((resolve) => { import('node:dns').then((d) => d.lookup(cfg.tlsHost, (e, a) => resolve(e ? `ERR:${e.code}` : `OK:${a}`.replace(/[0-9a-f:.]+$/i, 'addr')))); });
    out.tls = await new Promise((resolve) => {
      import('node:tls').then((tls) => {
        const s = tls.connect({ host: cfg.tlsHost, port: 443, servername: cfg.tlsHost, timeout: 10000 }, () => { const r = s.authorized ? 'TLS_OK' : `TLS_UNAUTH:${s.authorizationError}`; s.destroy(); resolve(r); });
        s.on('error', (e) => resolve(`ERR:${e.code ?? e.message.slice(0, 40)}`)); s.on('timeout', () => { s.destroy(); resolve('TIMEOUT'); });
      });
    });
  }

  // The staged executable, run by THIS identity with the disposable home: version, and whether it can see a sign-in (no token is ever printed).
  const run = (args) => {
    // stdout/stderr go to files in TEMP (named-pipe stdio from a restricted token is a separate question from running the program).
    const env = { ...process.env, CODEX_HOME: path.join(cfg.homeBase, 'codex'), LOCALAPPDATA: path.join(cfg.homeBase, 'local'), APPDATA: path.join(cfg.homeBase, 'roaming') };
    const o = path.join(process.env.TEMP, 'sw067-o.txt'); const e = path.join(process.env.TEMP, 'sw067-e.txt');
    const fo = fs.openSync(o, 'w'); const fe = fs.openSync(e, 'w');
    let r;
    try { r = spawnSync(cfg.codexExe, args, { env, timeout: 45000, windowsHide: true, shell: false, stdio: ['ignore', fo, fe] }); } finally { fs.closeSync(fo); fs.closeSync(fe); }
    const text = (fs.readFileSync(o, 'utf8') + '\n' + fs.readFileSync(e, 'utf8')).split(/\r?\n/).filter((l) => !l.startsWith('WARNING:')).join(' ').replace(/\s+/g, ' ').trim().slice(0, 160);
    fs.rmSync(o, { force: true }); fs.rmSync(e, { force: true });
    return { status: r.status, error: r.error ? r.error.code || 'SPAWN_ERR' : null, text };
  };
  out.codex_version = run(['--version']);
  out.codex_login_status = run(['login', 'status']);

  emit({ type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text: JSON.stringify(out) } });
  emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
});
