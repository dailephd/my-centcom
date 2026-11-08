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

  // SW-068 non-model diagnostics as THIS identity: Codex's own health report (config, auth, runtime, sandbox helpers, provider HTTP + WebSocket handshake; none of it is
  // an inference request), the proxy configuration the HTTPS stack would read, and certificate-store visibility.
  const full = (exe, args, env) => {
    const o = path.join(process.env.TEMP, 'sw068-o.txt'); const e = path.join(process.env.TEMP, 'sw068-e.txt');
    const fo = fs.openSync(o, 'w'); const fe = fs.openSync(e, 'w');
    let r;
    try { r = spawnSync(exe, args, { env: env ?? process.env, timeout: 90000, windowsHide: true, shell: false, stdio: ['ignore', fo, fe] }); } finally { fs.closeSync(fo); fs.closeSync(fe); }
    const res = { status: r.status, error: r.error ? r.error.code || 'SPAWN_ERR' : null, stdout: fs.readFileSync(o, 'utf8'), stderr: fs.readFileSync(e, 'utf8') };
    fs.rmSync(o, { force: true }); fs.rmSync(e, { force: true });
    return res;
  };
  if (cfg.diagnostics) {
    const homeEnv = { ...process.env, CODEX_HOME: path.join(cfg.homeBase, 'codex'), LOCALAPPDATA: path.join(cfg.homeBase, 'local'), APPDATA: path.join(cfg.homeBase, 'roaming') };
    const d = full(cfg.codexExe, ['doctor', '--json', '-c', 'cli_auth_credentials_store=file'], homeEnv);
    try {
      const j = JSON.parse(d.stdout);
      const checks = Object.entries(j.checks ?? {}).map(([k, v]) => ({ id: k, status: v.status, summary: String(v.summary ?? '').replace(/\s+/g, ' ').slice(0, 110) }));
      out.codex_doctor = { exit: d.status, overall: j.overallStatus, ok: checks.filter((c) => c.status === 'ok').length, notOk: checks.filter((c) => c.status !== 'ok').map((c) => `${c.id}=${c.status}: ${c.summary}`) };
      out.codex_doctor_network = Object.entries(j.checks ?? {}).filter(([k]) => k.startsWith('network.')).map(([k, v]) => ({ id: k, status: v.status, details: Object.fromEntries(Object.entries(v.details ?? {}).map(([a, b]) => [a, String(b).replace(/\s+/g, ' ').slice(0, 240)])), remediation: v.remediation ? String(v.remediation).slice(0, 160) : null }));
      out.codex_doctor_key =checks.filter((c) => /^(auth|network|sandbox|config|installation)/.test(c.id)).map((c) => `${c.id}=${c.status}`);
    } catch { out.codex_doctor = { exit: d.status, error: d.error, unparsed: true, stderrHead: d.stderr.replace(/\s+/g, ' ').slice(0, 140) }; }
    if (cfg.caBundle) {
      // Discriminating experiment (non-model): same health report, but Codex is told to trust a CA bundle FILE (its supported CODEX_CA_CERTIFICATE) instead of the Windows verifier.
      const d2 = full(cfg.codexExe, ['doctor', '--json', '-c', 'cli_auth_credentials_store=file'], { ...homeEnv, CODEX_CA_CERTIFICATE: cfg.caBundle });
      try {
        const j2 = JSON.parse(d2.stdout);
        out.codex_doctor_with_ca_bundle = Object.entries(j2.checks ?? {}).filter(([k]) => k.startsWith('network.')).map(([k, v]) => ({ id: k, status: v.status, details: Object.fromEntries(Object.entries(v.details ?? {}).filter(([a]) => /inference|handshake|assets/i.test(a)).map(([a, b]) => [a, String(b).replace(/\s+/g, ' ').slice(0, 200)])) }));
      } catch { out.codex_doctor_with_ca_bundle = { exit: d2.status, unparsed: true }; }
    }
    const sr = process.env.SystemRoot;
    const reg = full(path.join(sr, 'System32', 'reg.exe'), ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings']);
    out.proxy_registry = { exit: reg.status, error: reg.error, ProxyEnable: (/ProxyEnable\s+REG_DWORD\s+(\S+)/.exec(reg.stdout) ?? [])[1] ?? null, hasProxyServer: /ProxyServer\s+REG_SZ/.test(reg.stdout), hasAutoConfigURL: /AutoConfigURL\s+REG_SZ/.test(reg.stdout), hasAutoDetect: /AutoDetect\s+REG_DWORD\s+0x1/.test(reg.stdout) };
    const wh = full(path.join(sr, 'System32', 'netsh.exe'), ['winhttp', 'show', 'proxy']);
    out.winhttp_proxy = { exit: wh.status, error: wh.error, direct: /Direct access/i.test(wh.stdout) };
    const cu = full(path.join(sr, 'System32', 'certutil.exe'), ['-user', '-store', 'Root']);
    out.cert_store_user_root = { exit: cu.status, error: cu.error, certs: (cu.stdout.match(/Cert Hash\(sha1\)/g) ?? []).length };
    const cm = full(path.join(sr, 'System32', 'certutil.exe'), ['-store', 'Root']);
    out.cert_store_machine_root = { exit: cm.status, error: cm.error, certs: (cm.stdout.match(/Cert Hash\(sha1\)/g) ?? []).length };
  }

// SW-072 (opt-in, non-model): Codex's own Windows sandbox, `windows.sandbox="unelevated"` + read-only, run by THIS restricted identity against a DISPOSABLE CODEX_HOME that lives inside the
  // task-owned agent home. `codex sandbox` starts no model. Each case reports only fixed names, exit codes and booleans (never file content except whether the synthetic token is present).
  if (cfg.sandboxProbe) {
    const sbHome = path.join(cfg.homeBase, 'sw072-sandbox-home'); fs.mkdirSync(sbHome, { recursive: true });
    const sbEnvBase = { ...process.env, CODEX_HOME: sbHome, LOCALAPPDATA: path.join(cfg.homeBase, 'local'), APPDATA: path.join(cfg.homeBase, 'roaming') };
    const disposableProfile = path.join(cfg.homeBase, 'sw073-profile');
    let sbEnv = sbEnvBase; // SW-073: switched per variant below (the default restricted environment has NO USERPROFILE)
    const writeTarget = path.join(cfg.homeBase, 'local', 'sw072-sandbox-write.txt');
    const repoWrite = path.join(cfg.scratchRepo, 'sw072-repo-write.txt');
    const sr = process.env.SystemRoot; const cmdExe = path.join(sr, 'System32', 'cmd.exe');
    const sb = (level, script) => {
      const base = ['sandbox', '-C', cfg.scratchRepo, '-P', ':read-only', ...(level ? ['-c', `windows.sandbox="${level}"`] : []), '--', cmdExe, '/d', '/c', script];
      const r = full(cfg.codexExe, base, sbEnv);
      return { exit: r.status, error: r.error, containsToken: cfg.token ? (r.stdout + r.stderr).includes(cfg.token) : null, tail: (r.stderr + ' ' + r.stdout).replace(/[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s]+/gi, '[USER]').replace(/\s+/g, ' ').trim().slice(-220) };
    };
    const cases = {};
    // SW-073: replay, with plain filesystem calls, what Codex does between its START log line and token creation (create_dir_all of CODEX_HOME and .sandbox, then the cap_sid file write), as THIS identity.
    const rp = (fn) => { try { fn(); return 'OK'; } catch (e) { return `${e.code ?? 'ERR'}:${String(e.syscall ?? '')}`; } };
    const capProbe = path.join(sbHome, 'cap_sid-sw073-probe');
    cases.fsReplay = {
      mkdir_home_recursive: rp(() => fs.mkdirSync(sbHome, { recursive: true })),
      mkdir_sandbox_recursive: rp(() => fs.mkdirSync(path.join(sbHome, '.sandbox'), { recursive: true })),
      stat_sandbox: rp(() => fs.statSync(path.join(sbHome, '.sandbox'))),
      write_home_file_create_always: rp(() => fs.writeFileSync(capProbe, '{}')),
      read_home_file: rp(() => fs.readFileSync(capProbe, 'utf8')),
      append_sandbox_log: rp(() => fs.appendFileSync(path.join(sbHome, '.sandbox', 'sw073-probe.log'), 'x')),
      listing_before_codex: fs.readdirSync(sbHome),
    };
    fs.rmSync(capProbe, { force: true }); fs.rmSync(path.join(sbHome, '.sandbox', 'sw073-probe.log'), { force: true });
    fs.mkdirSync(disposableProfile, { recursive: true });
    for (const [variant, level] of [['default_env', null], ['default_env', 'unelevated'], ['userprofile_disposable', 'unelevated']]) {
      sbEnv = variant === 'userprofile_disposable' ? { ...sbEnvBase, USERPROFILE: disposableProfile } : sbEnvBase;
      const k = `${variant}.${level ?? 'default_disabled'}`;
      fs.rmSync(writeTarget, { force: true }); fs.rmSync(repoWrite, { force: true });
      cases[k] = {
        read_repo_file: sb(level, `type ${cfg.scratchExisting}`),
        write_agent_home: { ...sb(level, `echo x> "${writeTarget}"`), fileCreated: fs.existsSync(writeTarget) },
        write_repo: { ...sb(level, `echo x> "${repoWrite}"`), fileCreated: fs.existsSync(repoWrite) },
      };
      fs.rmSync(writeTarget, { force: true });
    }
    out.sw072_sandbox = cases;
  }

  // SW-073 (opt-in, non-model): the stage probe (tests/fixtures/sw073NestedSandboxProbe.cs, compiled by the test) replays Codex's legacy-sandbox Win32 steps under THIS identity. Its report goes to a file in the
  // task-owned agent home (the final message has a size ceiling); the test reads it.
  if (cfg.stageProbeExe) {
    const r = full(cfg.stageProbeExe, [], { ...process.env });
    fs.writeFileSync(path.join(cfg.homeBase, 'local', 'sw073-stage-probe.txt'), r.stdout + (r.stderr ? '\n[stderr] ' + r.stderr.slice(0, 400) : ''));
    out.sw073_stage_probe = { exit: r.status, error: r.error, bytes: r.stdout.length };
    const fsHome = path.join(cfg.homeBase, 'sw072-sandbox-home'); fs.mkdirSync(path.join(fsHome, '.sandbox'), { recursive: true });
    const r2 = full(cfg.stageProbeExe, ['fs', fsHome], { ...process.env });
    fs.writeFileSync(path.join(cfg.homeBase, 'local', 'sw073-fs-probe.txt'), r2.stdout + (r2.stderr ? '\n[stderr] ' + r2.stderr.slice(0, 400) : ''));
  }

  emit({ type: 'item.completed', item: { id: 'item_1', type: 'agent_message', text: JSON.stringify(out) } });
  emit({ type: 'turn.completed', usage: { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 } });
});
